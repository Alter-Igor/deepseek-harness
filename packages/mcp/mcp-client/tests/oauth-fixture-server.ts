/**
 * In-process OAuth 2.1-protected MCP fixture server for dsh-mcp-client tests.
 *
 * Speaks the real wire protocol the SDK client drives: RFC 9728 protected
 * resource metadata, RFC 8414 authorization server metadata, RFC 7591 dynamic
 * client registration, the authorization-code endpoint (S256 PKCE, state), and
 * a token endpoint that validates the PKCE code verifier before issuing
 * tokens. The MCP endpoint itself is a stateless Streamable HTTP server that
 * 401s with a `WWW-Authenticate` challenge until a valid bearer token is
 * presented, exactly like a real OAuth-protected server.
 *
 * @module
 */

import { createHash, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js'
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js'
import { z } from 'zod'

/** A code issued by the authorization endpoint, pending its token exchange. */
interface PendingAuthorization {
  codeChallenge: string
  state: string
  redirectUri: string
  clientId: string
}

/** Handle to a running OAuth fixture; tests drive and assert against it. */
export interface OAuthFixture {
  /** Server origin, e.g. `http://127.0.0.1:PORT`. */
  origin: string
  /** The protected MCP endpoint URL. */
  mcpUrl: string
  /** Access tokens currently accepted by the MCP endpoint. */
  validAccessTokens(): string[]
  /** Number of dynamic client registrations observed. */
  registrationCount(): number
  /** Stop the server and settle outstanding work. */
  close(): Promise<void>
  /** Revoke an issued access token so the next request 401s (refresh-path tests). */
  revokeAccessToken(token: string): void
  /** Revoke a refresh token so the next refresh fails with invalid_grant. */
  revokeRefreshToken(token: string): void
  /** Make the next authorization_code token exchange fail with HTTP 500 (recovery tests). */
  failNextTokenExchange(): void
}

function s256Challenge(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url')
}

/** Stateless Streamable HTTP MCP endpoint: a fresh McpServer per request. */
async function handleMcpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const server = new McpServer(
    { name: 'oauth-fixture', version: '1.0.0' },
    { capabilities: { tools: {} } },
  )
  server.registerTool('ping', {
    description: 'Replies pong.',
    inputSchema: {},
  }, async () => ({
    content: [{ type: 'text', text: 'pong' }],
  }))
  server.registerTool('shout', {
    description: 'Upper-cases a message.',
    inputSchema: { message: z.string().describe('Message to upper-case') },
  }, async args => ({
    content: [{ type: 'text', text: args.message.toUpperCase() }],
  }))
  const transport = new StreamableHTTPServerTransport({})
  res.on('close', () => { void transport.close(); void server.close() })
  await server.connect(transport as Transport)
  await transport.handleRequest(req, res)
}

/** Start the OAuth-protected fixture on an ephemeral loopback port. */
export async function startOAuthFixture(): Promise<OAuthFixture> {
  const validTokens = new Set<string>()
  const refreshToAccess = new Map<string, string>()
  const pendingCodes = new Map<string, PendingAuthorization>()
  const registeredRedirectUris = new Map<string, string[]>()
  let registrations = 0
  let failTokenExchange = false

  function issueTokens(): { accessToken: string; refreshToken: string } {
    const accessToken = `access-${randomUUID()}`
    const refreshToken = `refresh-${randomUUID()}`
    validTokens.add(accessToken)
    refreshToAccess.set(refreshToken, accessToken)
    return { accessToken, refreshToken }
  }

  async function route(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://localhost')

    // RFC 9728 protected resource metadata for the /mcp resource.
    if (url.pathname === '/.well-known/oauth-protected-resource/mcp' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({
        resource: `${origin}/mcp`,
        authorization_servers: [origin],
        scopes_supported: ['mcp'],
        bearer_methods_supported: ['header'],
      }))
      return
    }

    // RFC 8414 authorization server metadata.
    if (url.pathname === '/.well-known/oauth-authorization-server' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({
        issuer: origin,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/token`,
        registration_endpoint: `${origin}/register`,
        response_types_supported: ['code'],
        code_challenge_methods_supported: ['S256'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        token_endpoint_auth_methods_supported: ['none'],
        scopes_supported: ['mcp'],
      }))
      return
    }

    // RFC 7591 dynamic client registration (public client, no secret).
    if (url.pathname === '/register' && req.method === 'POST') {
      const body = JSON.parse(await readBody(req)) as { redirect_uris?: string[]; client_name?: string }
      const clientId = `fixture-client-${randomUUID()}`
      registrations += 1
      registeredRedirectUris.set(clientId, body.redirect_uris ?? [])
      res.writeHead(201, { 'content-type': 'application/json' })
      res.end(JSON.stringify({
        client_id: clientId,
        redirect_uris: body.redirect_uris ?? [],
        grant_types: ['authorization_code'],
        token_endpoint_auth_method: 'none',
        ...(body.client_name !== undefined ? { client_name: body.client_name } : {}),
      }))
      return
    }

    // Authorization endpoint: issue a code and redirect to the registered
    // callback with code + state, remembering the PKCE challenge.
    if (url.pathname === '/authorize' && req.method === 'GET') {
      const clientId = url.searchParams.get('client_id')
      const redirectUri = url.searchParams.get('redirect_uri')
      const state = url.searchParams.get('state')
      const codeChallenge = url.searchParams.get('code_challenge')
      const method = url.searchParams.get('code_challenge_method')
      const allowed = clientId !== null ? registeredRedirectUris.get(clientId) : undefined
      if (clientId === null || redirectUri === null || allowed === undefined || !allowed.includes(redirectUri)) {
        res.writeHead(400, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'invalid_request', error_description: 'unknown client or unregistered redirect_uri' }))
        return
      }
      if (state === null || codeChallenge === null || method !== 'S256') {
        res.writeHead(400, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'invalid_request', error_description: 'missing state, code_challenge, or non-S256 method' }))
        return
      }
      const code = `code-${randomUUID()}`
      pendingCodes.set(code, { codeChallenge, state, redirectUri, clientId })
      const location = `${redirectUri}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`
      res.writeHead(302, { location })
      res.end()
      return
    }

    // Token endpoint: authorization_code (PKCE-validated) or refresh_token grant.
    if (url.pathname === '/token' && req.method === 'POST') {
      const params = new URLSearchParams(await readBody(req))
      const grantType = params.get('grant_type')
      if (grantType === 'authorization_code') {
        const code = params.get('code')
        const codeVerifier = params.get('code_verifier')
        const redirectUri = params.get('redirect_uri')
        const clientId = params.get('client_id')
        const pending = code !== null ? pendingCodes.get(code) : undefined
        pendingCodes.delete(code ?? '')
        if (pending === undefined || codeVerifier === null || redirectUri !== pending.redirectUri || clientId !== pending.clientId
          || s256Challenge(codeVerifier) !== pending.codeChallenge) {
          res.writeHead(400, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'code, verifier, or redirect mismatch' }))
          return
        }
        if (failTokenExchange) {
          failTokenExchange = false
          res.writeHead(500, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'server_error' }))
          return
        }
        const { accessToken, refreshToken } = issueTokens()
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ access_token: accessToken, token_type: 'Bearer', expires_in: 3600, refresh_token: refreshToken, scope: 'mcp' }))
        return
      }
      if (grantType === 'refresh_token') {
        const refreshToken = params.get('refresh_token')
        if (refreshToken === null) {
          res.writeHead(400, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'missing refresh_token' }))
          return
        }
        const current = refreshToAccess.get(refreshToken)
        if (current === undefined) {
          res.writeHead(400, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'unknown refresh_token' }))
          return
        }
        validTokens.delete(current)
        const { accessToken } = issueTokens()
        refreshToAccess.set(refreshToken, accessToken)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ access_token: accessToken, token_type: 'Bearer', expires_in: 3600, refresh_token: refreshToken, scope: 'mcp' }))
        return
      }
      res.writeHead(400, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'unsupported_grant_type' }))
      return
    }

    // The protected MCP endpoint: bearer gate in front of the MCP handler.
    if (url.pathname === '/mcp') {
      const auth = req.headers.authorization
      const token = auth?.startsWith('Bearer ') ? auth.slice('Bearer '.length) : undefined
      if (token === undefined || !validTokens.has(token)) {
        res.writeHead(401, {
          'content-type': 'application/json',
          'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`,
        })
        res.end(JSON.stringify({ error: 'unauthorized' }))
        return
      }
      await handleMcpRequest(req, res)
      return
    }

    res.writeHead(404).end('Not found')
  }

  function readBody(req: IncomingMessage): Promise<string> {
    return new Promise<string>((resolvePromise, rejectPromise) => {
      const chunks: Buffer[] = []
      req.on('data', (chunk: Buffer) => { chunks.push(chunk) })
      req.on('end', () => { resolvePromise(Buffer.concat(chunks).toString('utf8')) })
      req.on('error', rejectPromise)
    })
  }

  const server: Server = createServer((req, res) => {
    route(req, res).catch((error: unknown) => {
      res.writeHead(500).end(String(error))
    })
  })
  await new Promise<void>((resolvePromise) => { server.listen(0, '127.0.0.1', resolvePromise) })
  const { port } = server.address() as AddressInfo
  const origin = `http://127.0.0.1:${port}`
  const mcpUrl = `${origin}/mcp`

  return {
    origin,
    mcpUrl,
    validAccessTokens: () => [...validTokens],
    registrationCount: () => registrations,
    close: () => new Promise<void>((resolvePromise) => { server.close(() => { resolvePromise() }) }),
    revokeAccessToken: (token: string) => { validTokens.delete(token) },
    revokeRefreshToken: (token: string) => { refreshToAccess.delete(token) },
    failNextTokenExchange: () => { failTokenExchange = true },
  }
}
