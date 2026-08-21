/**
 * Unit tests for the OAuth 2.1 provider and its config resolution: token
 * store persistence, PKCE/state handling, the redirect callback server, and
 * failure modes (timeout, abort, state mismatch, port collision).
 *
 * @module
 */

import { EventEmitter } from 'node:events'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, Server } from 'node:http'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// defaultOpenBrowser spawns through node:child_process; mock it so the
// platform-open path is exercised without opening a real browser.
const { spawnMock } = vi.hoisted(() => ({ spawnMock: vi.fn() }))
vi.mock('node:child_process', () => ({ spawn: spawnMock }))
import {
  createOAuthProvider,
  openCommandForPlatform,
  resolveOAuthConfig,
  type OAuthConfig,
  type OAuthLogger,
  type ResolvedOAuthConfig,
} from '@deepseek-ai/dsh-mcp-client/src/oauth.ts'

/** Collect messages instead of printing them. */
function testLogger(): { logger: OAuthLogger; messages: string[] } {
  const messages: string[] = []
  return {
    logger: {
      info: (message) => { messages.push(`info: ${message}`) },
      warn: (message) => { messages.push(`warn: ${message}`) },
      error: (message) => { messages.push(`error: ${message}`) },
    },
    messages,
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

/** Fetch a URL, retrying while the callback server is still coming up. */
async function fetchWithRetry(url: string, init?: RequestInit, attempts = 50): Promise<Response> {
  let lastError: unknown
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      return await fetch(url, init)
    } catch (error) {
      lastError = error
      await new Promise((resolvePromise) => { setTimeout(resolvePromise, 20) })
    }
  }
  throw lastError
}

describe('resolveOAuthConfig', () => {
  const base: OAuthConfig = { clientId: 'test-client', redirectUrl: 'http://127.0.0.1:40123/callback' }

  it('defaults the token store under the harness home and the authorization timeout', () => {
    const home = join(tmpdir(), `dsh-oauth-default-${Date.now()}`)
    const previous = process.env.DSH_HOME
    process.env.DSH_HOME = home
    try {
      const resolved = resolveOAuthConfig(base, 'mcp-client(t): oauth', 't')
      expect(resolved.tokenFile).toBe(join(home, 'mcp-oauth', 't.json'))
      expect(resolved.authorizationTimeoutMs).toBe(300_000)
      expect(resolved.redirectUrl.toString()).toBe(base.redirectUrl)
      expect(resolved.clientId).toBe('test-client')
    } finally {
      if (previous === undefined) delete process.env.DSH_HOME
      else process.env.DSH_HOME = previous
    }
  })

  it('expands ~ in an explicit tokenFile override', () => {
    const resolved = resolveOAuthConfig(
      { ...base, tokenFile: '~/oauth-tokens.json' },
      'mcp-client(t): oauth',
      't',
    )
    expect(resolved.tokenFile).toBe(join(homedir(), 'oauth-tokens.json'))
  })

  it('rejects an empty clientId', () => {
    expect(() => resolveOAuthConfig({ ...base, clientId: '  ' }, 'mcp-client(t): oauth', 't'))
      .toThrow('clientId must not be empty')
  })

  it('rejects a non-URL redirectUrl', () => {
    expect(() => resolveOAuthConfig({ ...base, redirectUrl: 'not a url' }, 'mcp-client(t): oauth', 't'))
      .toThrow('redirectUrl must be a valid URL')
  })

  it('rejects non-http and non-loopback redirect URLs', () => {
    expect(() => resolveOAuthConfig({ ...base, redirectUrl: 'https://example.com/callback' }, 'mcp-client(t): oauth', 't'))
      .toThrow('must use http on a loopback host')
    expect(() => resolveOAuthConfig({ ...base, redirectUrl: 'http://example.com/callback' }, 'mcp-client(t): oauth', 't'))
      .toThrow('must use a loopback host')
    expect(() => resolveOAuthConfig({ ...base, redirectUrl: 'http://127.0.0.1/callback' }, 'mcp-client(t): oauth', 't'))
      .toThrow('must include an explicit port')
  })

  it('rejects an out-of-bounds authorization timeout', () => {
    expect(() => resolveOAuthConfig({ ...base, authorizationTimeoutMs: 0 }, 'mcp-client(t): oauth', 't'))
      .toThrow('authorizationTimeoutMs must be a positive finite number')
  })

  it('passes scope through to the resolved config', () => {
    const resolved = resolveOAuthConfig({ ...base, scope: 'mcp read' }, 'mcp-client(t): oauth', 't')
    expect(resolved.scope).toBe('mcp read')
  })
})

describe('DshOAuthClientProvider', () => {
  let home: string
  let resolved: ResolvedOAuthConfig
  let logger: OAuthLogger
  let messages: string[]

  beforeEach(async () => {
    home = await mkdtemp(join(tmpdir(), 'dsh-oauth-provider-'))
    const port = await freePort()
    resolved = resolveOAuthConfig(
      { clientId: 'test-client', redirectUrl: `http://127.0.0.1:${port}/callback`, tokenFile: join(home, 'tokens.json') },
      'mcp-client(t): oauth',
      't',
    )
    const built = testLogger()
    logger = built.logger
    messages = built.messages
    // Tests that do not inject an opener reach defaultOpenBrowser; give the
    // mocked spawn a real EventEmitter child so `child.on('error')` works.
    spawnMock.mockClear()
    spawnMock.mockReturnValue(new EventEmitter())
  })

  afterEach(async () => {
    await rm(home, { recursive: true, force: true })
  })

  it('persists and reloads tokens and client information', async () => {
    const opened = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    await opened.saveClientInformation({ client_id: 'registered-client' })
    await opened.saveTokens({ access_token: 'access-1', token_type: 'Bearer', refresh_token: 'refresh-1', expires_in: 3600 })

    const reloaded = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(reloaded.clientInformation()).toEqual({ client_id: 'registered-client' })
    expect(reloaded.tokens()).toEqual({ access_token: 'access-1', token_type: 'Bearer', refresh_token: 'refresh-1', expires_in: 3600 })

    const raw = JSON.parse(await readFile(resolved.tokenFile, 'utf8')) as { tokens?: unknown; clientInformation?: unknown }
    expect(raw.tokens).toBeDefined()
    expect(raw.clientInformation).toBeDefined()
  })

  it('degrades to an empty store when the token file is corrupt, with a warning', async () => {
    // Valid JSON of the wrong shape fails schema validation, not JSON parsing.
    await writeFile(resolved.tokenFile, '{"tokens": 42}')
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(provider.tokens()).toBeUndefined()
    expect(messages.some(message => message.includes('token store') && message.includes('invalid'))).toBe(true)
  })

  it('degrades to an empty store when the token file is malformed JSON, with a warning', async () => {
    await writeFile(resolved.tokenFile, '{ not json')
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(provider.tokens()).toBeUndefined()
    expect(messages.some(message => message.includes('could not read token store'))).toBe(true)
  })

  it('starts empty when the token file is absent', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(provider.tokens()).toBeUndefined()
    expect(provider.clientInformation()).toBeUndefined()
  })

  it('discards a stored client registered under a different oauth configuration', async () => {
    const first = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    await first.saveClientInformation({ client_id: 'registered-client' })
    await first.saveTokens({ access_token: 'access-1', token_type: 'Bearer' })

    const otherPort = await freePort()
    const changed = resolveOAuthConfig(
      { clientId: 'test-client', redirectUrl: `http://127.0.0.1:${otherPort}/callback`, tokenFile: resolved.tokenFile },
      'mcp-client(t): oauth',
      't',
    )
    const second = await createOAuthProvider(changed, logger, 'mcp-client(t)')
    expect(second.clientInformation()).toBeUndefined()
    expect(second.tokens()).toBeUndefined()
    expect(messages.some(message => message.includes('registered under a different oauth configuration'))).toBe(true)
  })

  it('discards a stored client from a pre-fingerprint store', async () => {
    // A store without a clientFingerprint predates identity binding and cannot
    // be trusted against the current config.
    await writeFile(resolved.tokenFile, JSON.stringify({ clientInformation: { client_id: 'old-client' } }))
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(provider.clientInformation()).toBeUndefined()
    expect(messages.some(message => message.includes('registered under a different oauth configuration'))).toBe(true)
  })

  it('generates a fresh CSRF state per authorization', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(provider.state()).not.toBe(provider.state())
  })

  it('round-trips the PKCE code verifier and fails loud when requested early', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(() => provider.codeVerifier()).toThrow('requested before it was saved')
    provider.saveCodeVerifier('verifier-1')
    expect(provider.codeVerifier()).toBe('verifier-1')
  })

  it('resolves when the callback carries the right code and state', async () => {
    const captured: { url?: string } = {}
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)', (url) => { captured.url = url })
    const state = provider.state()
    const authorizationUrl = new URL('https://authorization-server.example/authorize')
    authorizationUrl.searchParams.set('state', state)
    const wait = provider.redirectToAuthorization(authorizationUrl)
    expect(captured.url).toBe(authorizationUrl.toString())

    await fetchWithRetry(`${resolved.redirectUrl.origin}/callback?code=abc&state=${state}`)
    await wait
    expect(provider.takePendingCode()).toBe('abc')
    expect(provider.takePendingCode()).toBeUndefined()
  })

  it('rejects a callback with a mismatched state', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    provider.state()
    const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))
    const rejection = expect(wait).rejects.toThrow('missing or mismatched state')
    await fetchWithRetry(`${resolved.redirectUrl.origin}/callback?code=abc&state=wrong`)
    await rejection
  })

  it('rejects a callback carrying an authorization error', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    provider.state()
    const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))
    const rejection = expect(wait).rejects.toThrow('authorization failed: access_denied')
    await fetchWithRetry(`${resolved.redirectUrl.origin}/callback?error=access_denied`)
    await rejection
  })

  it('times out when the user never completes the authorization', async () => {
    const port = await freePort()
    const short = resolveOAuthConfig(
      { clientId: 'test-client', redirectUrl: `http://127.0.0.1:${port}/callback`, tokenFile: join(home, 'timeout.json'), authorizationTimeoutMs: 100 },
      'mcp-client(t): oauth',
      't',
    )
    const provider = await createOAuthProvider(short, logger, 'mcp-client(t)')
    provider.state()
    await expect(provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize')))
      .rejects.toThrow('timed out after 100ms')
  })

  it('aborts a pending authorization on dispose', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    provider.state()
    const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))
    provider.dispose()
    await expect(wait).rejects.toThrow('aborted — the plugin was disposed or reloaded')
  })

  it('rejects a second authorization while one is pending', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    provider.state()
    const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))
    await expect(provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize')))
      .rejects.toThrow('already in progress')
    provider.dispose()
    await expect(wait).rejects.toThrow('aborted')
  })

  it('fails loud when the callback port is already in use', async () => {
    const blocked = createServer()
    await new Promise<void>((resolvePromise) => { blocked.listen(Number(resolved.redirectUrl.port), '127.0.0.1', resolvePromise) })
    try {
      const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
      provider.state()
      await expect(provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize')))
        .rejects.toThrow('callback port is already in use')
    } finally {
      await new Promise<void>((resolvePromise) => { blocked.close(() => { resolvePromise() }) })
    }
  })

  it('invalidateCredentials drops the requested credential scope from memory and disk', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    await provider.saveClientInformation({ client_id: 'registered-client' })
    await provider.saveTokens({ access_token: 'access-1', token_type: 'Bearer' })

    await provider.invalidateCredentials('tokens')
    expect(provider.tokens()).toBeUndefined()
    expect(provider.clientInformation()).toEqual({ client_id: 'registered-client' })

    await provider.invalidateCredentials('all')
    expect(provider.clientInformation()).toBeUndefined()

    const reloaded = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(reloaded.tokens()).toBeUndefined()
    expect(reloaded.clientInformation()).toBeUndefined()
  })

  it('logs but does not throw when the token store cannot be written', async () => {
    // A directory at the store path makes the rename fail portably.
    await mkdir(resolved.tokenFile)
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    await provider.saveTokens({ access_token: 'access-1', token_type: 'Bearer' })
    expect(messages.some(message => message.includes('could not persist token store'))).toBe(true)
    // In-memory state still serves the session.
    expect(provider.tokens()).toEqual({ access_token: 'access-1', token_type: 'Bearer' })
  })

  it('exposes the redirectUrl and static client metadata for dynamic registration', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(provider.redirectUrl.toString()).toBe(resolved.redirectUrl.toString())
    expect(provider.clientMetadata).toEqual({
      redirect_uris: [resolved.redirectUrl.toString()],
      grant_types: ['authorization_code'],
      token_endpoint_auth_method: 'none',
    })
  })

  it('declares the configured scope in client metadata', async () => {
    const port = await freePort()
    const withScope = resolveOAuthConfig(
      { clientId: 'test-client', redirectUrl: `http://127.0.0.1:${port}/callback`, tokenFile: join(home, 'scope.json'), scope: 'mcp read' },
      'mcp-client(t): oauth',
      't',
    )
    const provider = await createOAuthProvider(withScope, logger, 'mcp-client(t)')
    expect(provider.clientMetadata.scope).toBe('mcp read')
  })

  it('serves 404 for a callback path mismatch and 405 for a non-GET callback', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    provider.state()
    const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))
    const rejection = expect(wait).rejects.toThrow('aborted')

    const wrongPath = await fetchWithRetry(`${resolved.redirectUrl.origin}/other`)
    expect(wrongPath.status).toBe(404)

    const nonGet = await fetchWithRetry(
      `${resolved.redirectUrl.origin}${resolved.redirectUrl.pathname}?code=abc&state=xyz`,
      { method: 'POST' },
    )
    expect(nonGet.status).toBe(405)

    provider.dispose()
    await rejection
  })

  it('recovers when the callback port is transiently held', async () => {
    const blocked = createServer()
    await new Promise<void>((resolvePromise) => { blocked.listen(Number(resolved.redirectUrl.port), '127.0.0.1', resolvePromise) })
    try {
      const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
      const state = provider.state()
      const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))
      // Free the port before the first bind retry fires.
      await new Promise((resolvePromise) => { setTimeout(resolvePromise, 50) })
      await new Promise<void>((resolvePromise) => { blocked.close(() => { resolvePromise() }) })
      await fetchWithRetry(`${resolved.redirectUrl.origin}${resolved.redirectUrl.pathname}?code=abc&state=${state}`)
      await wait
      expect(provider.takePendingCode()).toBe('abc')
    } finally {
      await new Promise<void>((resolvePromise) => { blocked.close(() => { resolvePromise() }) }).catch(() => {})
    }
  })

  it('ignores a bind retry that fires after the authorization settled', async () => {
    const blocked = createServer()
    await new Promise<void>((resolvePromise) => { blocked.listen(Number(resolved.redirectUrl.port), '127.0.0.1', resolvePromise) })
    try {
      const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
      provider.state()
      const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))
      const rejection = expect(wait).rejects.toThrow('aborted')
      // Let the first bind fail and schedule its retry before settling, so a
      // pending retry observes the settled flag when it fires.
      await new Promise((resolvePromise) => { setTimeout(resolvePromise, 150) })
      provider.dispose()
      await new Promise((resolvePromise) => { setTimeout(resolvePromise, 250) })
      await rejection
    } finally {
      await new Promise<void>((resolvePromise) => { blocked.close(() => { resolvePromise() }) }).catch(() => {})
    }
  })

  it('reports a non-EADDRINUSE callback server failure', async () => {
    const listenSpy = vi.spyOn(Server.prototype, 'listen').mockImplementation(function (this: Server) {
      process.nextTick(() => {
        this.emit('error', Object.assign(new Error('listen failed'), { code: 'EADDRNOTAVAIL' }))
      })
      return this
    })
    try {
      const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
      provider.state()
      await expect(provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize')))
        .rejects.toThrow('callback server failed: Error: listen failed')
    } finally {
      listenSpy.mockRestore()
    }
  })

  it('default browser open spawns the platform command and swallows child errors', async () => {
    const child = new EventEmitter()
    spawnMock.mockReturnValue(child)
    const port = await freePort()
    const cfg = resolveOAuthConfig(
      { clientId: 'test-client', redirectUrl: `http://127.0.0.1:${port}/callback`, tokenFile: join(home, 'browser.json') },
      'mcp-client(t): oauth',
      't',
    )
    // No opener injected: the provider uses the platform default.
    const provider = await createOAuthProvider(cfg, logger, 'mcp-client(t)')
    const state = provider.state()
    const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))

    expect(spawnMock).toHaveBeenCalledTimes(1)
    const expected = process.platform === 'win32' ? 'cmd' : process.platform === 'darwin' ? 'open' : 'xdg-open'
    expect(spawnMock.mock.calls[0]?.[0]).toBe(expected)

    // A failed spawn is swallowed: the logged URL remains the fallback.
    child.emit('error', new Error('ENOENT'))

    await fetchWithRetry(`${cfg.redirectUrl.origin}${cfg.redirectUrl.pathname}?code=abc&state=${state}`)
    await wait
    expect(provider.takePendingCode()).toBe('abc')
  })

  it('invalidateCredentials clears only the requested scope', async () => {
    const provider = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    await provider.saveClientInformation({ client_id: 'registered-client' })
    await provider.saveTokens({ access_token: 'access-1', token_type: 'Bearer' })
    provider.saveCodeVerifier('verifier-1')

    await provider.invalidateCredentials('client')
    expect(provider.clientInformation()).toBeUndefined()
    expect(provider.tokens()).toEqual({ access_token: 'access-1', token_type: 'Bearer' })
    expect(provider.codeVerifier()).toBe('verifier-1')

    await provider.invalidateCredentials('verifier')
    expect(() => provider.codeVerifier()).toThrow('requested before it was saved')
    expect(provider.tokens()).toEqual({ access_token: 'access-1', token_type: 'Bearer' })

    await provider.invalidateCredentials('discovery')
    expect(provider.tokens()).toEqual({ access_token: 'access-1', token_type: 'Bearer' })

    await provider.invalidateCredentials('tokens')
    expect(provider.tokens()).toBeUndefined()

    const reloaded = await createOAuthProvider(resolved, logger, 'mcp-client(t)')
    expect(reloaded.tokens()).toBeUndefined()
    expect(reloaded.clientInformation()).toBeUndefined()
  })
})

describe('browser open', () => {
  it('selects the platform open command', () => {
    expect(openCommandForPlatform('https://as.example/authorize', 'win32')).toEqual(['cmd', ['/c', 'start', '', 'https://as.example/authorize']])
    expect(openCommandForPlatform('https://as.example/authorize', 'darwin')).toEqual(['open', ['https://as.example/authorize']])
    expect(openCommandForPlatform('https://as.example/authorize', 'linux')).toEqual(['xdg-open', ['https://as.example/authorize']])
  })

  it('completes the authorization with a no-op opener (headless/CI)', async () => {
    const home = await mkdtemp(join(tmpdir(), 'dsh-oauth-browser-'))
    try {
      const port = await freePort()
      const resolved = resolveOAuthConfig(
        { clientId: 'test-client', redirectUrl: `http://127.0.0.1:${port}/callback`, tokenFile: join(home, 'tokens.json') },
        'mcp-client(t): oauth',
        't',
      )
      const built = testLogger()
      const provider = await createOAuthProvider(resolved, built.logger, 'mcp-client(t)', () => {})
      const state = provider.state()
      const wait = provider.redirectToAuthorization(new URL('https://authorization-server.example/authorize'))
      await fetchWithRetry(`${resolved.redirectUrl.origin}/callback?code=abc&state=${state}`)
      await wait
      expect(provider.takePendingCode()).toBe('abc')
    } finally {
      await rm(home, { recursive: true, force: true })
    }
  })
})
