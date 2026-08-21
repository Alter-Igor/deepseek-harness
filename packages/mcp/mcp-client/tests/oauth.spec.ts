/**
 * Integration tests for dsh-mcp-client OAuth 2.1: the real MCP SDK OAuth
 * client driven against the local OAuth fixture — RFC 9728 discovery, RFC
 * 7591 dynamic registration, S256 PKCE authorization, token exchange through
 * `transport.finishAuth`, the refresh path, and the invalid-grant recovery
 * loop. All keyless and local.
 *
 * @module
 */

import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js'
import {
  createOAuthProvider,
  resolveOAuthConfig,
  type OAuthLogger,
} from '@deepseek-ai/dsh-mcp-client/src/oauth.ts'
import { startOAuthFixture, type OAuthFixture } from './oauth-fixture-server.ts'

function testLogger(): OAuthLogger {
  return {
    info: () => {},
    warn: () => {},
    error: () => {},
  }
}

/** A loopback port that was free a moment ago; good enough for test servers. */
async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolvePromise) => { server.listen(0, '127.0.0.1', resolvePromise) })
  const { port } = server.address() as AddressInfo
  await new Promise<void>((resolvePromise) => { server.close(() => { resolvePromise() }) })
  return port
}

/** Wait until the provider captured the authorization URL it was asked to open. */
async function waitForAuthorizationUrl(captured: { url?: string | undefined }): Promise<string> {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (captured.url !== undefined) return captured.url
    await new Promise((resolvePromise) => { setTimeout(resolvePromise, 20) })
  }
  throw new Error('provider never captured an authorization URL')
}

/**
 * Simulate the user's browser: follow the authorization URL to the fixture,
 * which 302s to the callback with code + state; the callback response is
 * fetched with retries because the provider's callback server may still be
 * binding.
 */
async function completeBrowserAuthorization(authorizationUrl: string): Promise<void> {
  const response = await fetch(authorizationUrl, { redirect: 'manual' })
  expect(response.status).toBe(302)
  const location = response.headers.get('location')
  expect(location).not.toBeNull()
  const callbackUrl = location as string
  for (let attempt = 0; attempt < 50; attempt++) {
    try {
      const callback = await fetch(callbackUrl)
      expect(callback.status).toBe(200)
      return
    } catch {
      await new Promise((resolvePromise) => { setTimeout(resolvePromise, 20) })
    }
  }
  throw new Error('callback server never accepted the redirect')
}

describe('MCP OAuth 2.1 against the fixture', () => {
  let fixture: OAuthFixture
  let home: string
  let resolved: ReturnType<typeof resolveOAuthConfig>
  let captured: { url?: string | undefined }
  const logger = testLogger()

  beforeAll(async () => {
    fixture = await startOAuthFixture()
    home = await mkdtemp(join(tmpdir(), 'dsh-oauth-int-'))
    const port = await freePort()
    resolved = resolveOAuthConfig(
      {
        clientId: 'integration-client',
        redirectUrl: `http://127.0.0.1:${port}/callback`,
        tokenFile: join(home, 'tokens.json'),
        authorizationTimeoutMs: 30_000,
      },
      'mcp-client(t): oauth',
      't',
    )
    captured = { url: undefined }
  }, 30_000)

  beforeEach(async () => {
    // Each test starts unauthenticated: drop any store the previous test wrote.
    await rm(resolved.tokenFile, { force: true })
    captured.url = undefined
  })

  afterAll(async () => {
    await rm(home, { recursive: true, force: true })
    await fixture.close()
  })

  it('discovers, registers, authorizes with PKCE, and connects', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)', (url) => { captured.url = url })
    const transport = new StreamableHTTPClientTransport(new URL(fixture.mcpUrl), { authProvider: provider })
    const client = new Client({ name: 'oauth-integration', version: '0.0.1' }, { capabilities: {} })

    // The first connect blocks on the browser authorization and then fails
    // with the SDK's UnauthorizedError — the documented interactive pattern.
    const firstConnect = client.connect(transport as Transport)
    const firstRejection = expect(firstConnect).rejects.toThrow()
    const authorizationUrl = await waitForAuthorizationUrl(captured)
    await completeBrowserAuthorization(authorizationUrl)
    await firstRejection

    // The connection supervisor's job: exchange the captured code, reconnect.
    const pendingCode = provider.takePendingCode()
    if (pendingCode === undefined) throw new Error('expected a captured authorization code')
    await transport.finishAuth(pendingCode)

    const freshTransport = new StreamableHTTPClientTransport(new URL(fixture.mcpUrl), { authProvider: provider })
    const freshClient = new Client({ name: 'oauth-integration', version: '0.0.1' }, { capabilities: {} })
    await freshClient.connect(freshTransport as Transport)
    const tools = await freshClient.listTools()
    expect(tools.tools.map(tool => tool.name)).toContain('ping')

    expect(provider.tokens()?.access_token).toBeDefined()
    expect(provider.tokens()?.refresh_token).toBeDefined()
    expect(fixture.registrationCount()).toBeGreaterThanOrEqual(1)

    await freshClient.close()
    await client.close()
  }, 30_000)

  it('refreshes an expired access token without user interaction', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)', (url) => { captured.url = url })
    const transport = new StreamableHTTPClientTransport(new URL(fixture.mcpUrl), { authProvider: provider })
    const client = new Client({ name: 'oauth-integration', version: '0.0.1' }, { capabilities: {} })

    const firstConnect = client.connect(transport as Transport)
    const firstRejection = expect(firstConnect).rejects.toThrow()
    const authorizationUrl = await waitForAuthorizationUrl(captured)
    await completeBrowserAuthorization(authorizationUrl)
    await firstRejection
    const pendingCode = provider.takePendingCode()
    if (pendingCode === undefined) throw new Error('expected a captured authorization code')
    await transport.finishAuth(pendingCode)

    // Expire the stored access token; the refresh token stays valid.
    const stored = provider.tokens() as { refresh_token: string }
    await provider.saveTokens({ access_token: 'stale-access', token_type: 'Bearer', refresh_token: stored.refresh_token })

    const freshTransport = new StreamableHTTPClientTransport(new URL(fixture.mcpUrl), { authProvider: provider })
    const freshClient = new Client({ name: 'oauth-integration', version: '0.0.1' }, { capabilities: {} })
    await freshClient.connect(freshTransport as Transport)
    const tools = await freshClient.listTools()
    expect(tools.tools.map(tool => tool.name)).toContain('ping')
    expect(provider.tokens()?.access_token).not.toBe('stale-access')
    expect(fixture.validAccessTokens()).not.toContain('stale-access')

    await freshClient.close()
    await client.close()
  }, 30_000)

  it('re-authorizes after a revoked refresh token (invalid_grant recovery)', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)', (url) => { captured.url = url })
    const transport = new StreamableHTTPClientTransport(new URL(fixture.mcpUrl), { authProvider: provider })
    const client = new Client({ name: 'oauth-integration', version: '0.0.1' }, { capabilities: {} })

    const firstConnect = client.connect(transport as Transport)
    const firstRejection = expect(firstConnect).rejects.toThrow()
    const firstUrl = await waitForAuthorizationUrl(captured)
    await completeBrowserAuthorization(firstUrl)
    await firstRejection
    const firstCode = provider.takePendingCode()
    if (firstCode === undefined) throw new Error('expected a captured authorization code')
    await transport.finishAuth(firstCode)

    // Revoke the refresh token and mark the stored access token stale: the
    // next connect must fail refresh, invalidate credentials, and drive the
    // user through a fresh authorization.
    const stored = provider.tokens() as { access_token: string; refresh_token: string }
    fixture.revokeRefreshToken(stored.refresh_token)
    await provider.saveTokens({ access_token: 'stale-access', token_type: 'Bearer', refresh_token: stored.refresh_token })
    captured.url = undefined

    const freshTransport = new StreamableHTTPClientTransport(new URL(fixture.mcpUrl), { authProvider: provider })
    const freshClient = new Client({ name: 'oauth-integration', version: '0.0.1' }, { capabilities: {} })
    const secondConnect = freshClient.connect(freshTransport as Transport)
    const secondRejection = expect(secondConnect).rejects.toThrow()
    const secondUrl = await waitForAuthorizationUrl(captured)
    await completeBrowserAuthorization(secondUrl)
    await secondRejection
    const secondCode = provider.takePendingCode()
    if (secondCode === undefined) throw new Error('expected a captured authorization code')
    await freshTransport.finishAuth(secondCode)

    const finalTransport = new StreamableHTTPClientTransport(new URL(fixture.mcpUrl), { authProvider: provider })
    const finalClient = new Client({ name: 'oauth-integration', version: '0.0.1' }, { capabilities: {} })
    await finalClient.connect(finalTransport as Transport)
    const tools = await finalClient.listTools()
    expect(tools.tools.map(tool => tool.name)).toContain('ping')

    await finalClient.close()
    await freshClient.close()
    await client.close()
  }, 30_000)
})
