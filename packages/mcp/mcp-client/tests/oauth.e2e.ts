/**
 * End-to-end tests for dsh-mcp-client OAuth 2.1: the plugin composition
 * against the local OAuth fixture — interactive authorization through the
 * supervisor's finishAuth retry, tool discovery and execution, restart from
 * persisted tokens without user interaction, and transparent refresh after
 * access-token revocation. No API key needed; all servers are local.
 *
 * @module
 */

import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import ToolRuntime from '@deepseek-ai/dsh-tools'
import { CallId } from '@deepseek-ai/dsh-llm'
import { apply } from '@deepseek-ai/dsh-mcp-client/src/index.ts'
import type { Config } from '@deepseek-ai/dsh-mcp-client'
import { startOAuthFixture, type OAuthFixture } from './oauth-fixture-server.ts'

// apply() constructs the provider with the real defaultOpenBrowser; mock the
// spawn so test runs never open a real browser tab on the developer's machine.
const { spawnMock } = vi.hoisted(() => ({
  spawnMock: vi.fn(() => ({ on: vi.fn(), once: vi.fn() })),
}))
vi.mock('node:child_process', () => ({ spawn: spawnMock }))

const testToolSignal = new AbortController().signal

async function mountRegistry(): Promise<Context> {
  const ctx = new Context()
  await ctx.plugin(SystemPrompt)
  await ctx.plugin(ToolRuntime)
  return ctx
}

async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolvePromise) => { server.listen(0, '127.0.0.1', resolvePromise) })
  const { port } = server.address() as AddressInfo
  await new Promise<void>((resolvePromise) => { server.close(() => { resolvePromise() }) })
  return port
}

function sleep(ms: number): Promise<void> {
  const gate: PromiseWithResolvers<void> = Promise.withResolvers()
  setTimeout(gate.resolve, ms)
  return gate.promise
}

/** Narrow a result content block to its text, failing the test on any other shape. */
function textOf(block: unknown): string {
  if (block && typeof block === 'object' && 'text' in block && typeof block.text === 'string') {
    return block.text
  }
  throw new Error(`expected a text content block, got ${JSON.stringify(block)}`)
}

let callSeq = 0
function nextCallId(): CallId {
  return CallId(`oauth-e2e-${++callSeq}`)
}

/** The provider logs the authorization URL on `ctx.logger.info`. */
function authorizationUrlFromLog(calls: unknown[][]): string | undefined {
  for (const call of calls) {
    const first = call[0]
    const message = typeof first === 'string' ? first : ''
    const match = message.match(/https?:\/\/\S+/)
    if (match !== null && message.includes('authorization required')) return match[0]
  }
  return undefined
}

async function waitForAuthorizationUrl(calls: unknown[][]): Promise<string> {
  for (let attempt = 0; attempt < 200; attempt++) {
    const url = authorizationUrlFromLog(calls)
    if (url !== undefined) return url
    await sleep(20)
  }
  throw new Error('the plugin never logged an authorization URL')
}

/** Follow the fixture's 302 to the callback, retrying while it binds. */
async function completeBrowserAuthorization(authorizationUrl: string): Promise<void> {
  const response = await fetch(authorizationUrl, { redirect: 'manual' })
  expect(response.status).toBe(302)
  const location = response.headers.get('location')
  expect(location).not.toBeNull()
  for (let attempt = 0; attempt < 50; attempt++) {
    try {
      const callback = await fetch(location as string)
      expect(callback.status).toBe(200)
      return
    } catch {
      await sleep(20)
    }
  }
  throw new Error('callback server never accepted the redirect')
}

describe('mcp-client OAuth e2e', () => {
  let fixture: OAuthFixture
  let home: string
  let port: number

  beforeAll(async () => {
    fixture = await startOAuthFixture()
    home = await mkdtemp(join(tmpdir(), 'mcp-oauth-e2e-'))
    port = await freePort()
  }, 30_000)

  afterAll(async () => {
    await rm(home, { recursive: true, force: true })
    await fixture.close()
  })

  function config(tokenFile = join(home, 'tokens.json')): Config {
    return {
      transport: 'streamable-http',
      serverName: 'secure',
      url: fixture.mcpUrl,
      headers: {},
      oauth: {
        clientId: 'e2e-client',
        redirectUrl: `http://127.0.0.1:${port}/callback`,
        tokenFile,
        authorizationTimeoutMs: 60_000,
      },
      toolCallTimeoutMs: 30_000,
      failOnStartupError: true,
    }
  }

  it('registers tools after the interactive authorization and executes them', async () => {
    const ctx = await mountRegistry()
    const infoSpy = vi.spyOn(ctx.logger, 'info')
    const start = apply(ctx, config())
    const authorizationUrl = await waitForAuthorizationUrl(infoSpy.mock.calls)
    await completeBrowserAuthorization(authorizationUrl)
    await start

    const names = ctx.tools.schemas().map(schema => schema.name)
    expect(names).toContain('mcp__secure__ping')
    expect(names).toContain('mcp__secure__shout')

    const result = await ctx.tools.execute({
      signal: testToolSignal,
      callId: nextCallId(), name: 'mcp__secure__ping', arguments: {},
    })
    expect(result.isError).toBe(false)
    expect(textOf(result.content[0])).toBe('pong')

    const shout = await ctx.tools.execute({
      signal: testToolSignal,
      callId: nextCallId(), name: 'mcp__secure__shout', arguments: { message: 'quiet' },
    })
    expect(shout.isError).toBe(false)
    expect(textOf(shout.content[0])).toBe('QUIET')

    await ctx.fiber.dispose()
  }, 60_000)

  it('reuses persisted tokens on restart without re-authorizing', async () => {
    const restartStore = join(home, 'restart.json')
    const firstCtx = await mountRegistry()
    const firstSpy = vi.spyOn(firstCtx.logger, 'info')
    const firstStart = apply(firstCtx, config(restartStore))
    const authorizationUrl = await waitForAuthorizationUrl(firstSpy.mock.calls)
    await completeBrowserAuthorization(authorizationUrl)
    await firstStart
    await firstCtx.fiber.dispose()

    const secondCtx = await mountRegistry()
    const secondSpy = vi.spyOn(secondCtx.logger, 'info')
    const secondStart = apply(secondCtx, config(restartStore))
    await secondStart
    expect(authorizationUrlFromLog(secondSpy.mock.calls)).toBeUndefined()

    const names = secondCtx.tools.schemas().map(schema => schema.name)
    expect(names).toContain('mcp__secure__ping')

    await secondCtx.fiber.dispose()
  }, 60_000)

  it('refreshes transparently after the access token is revoked', async () => {
    const ctx = await mountRegistry()
    const infoSpy = vi.spyOn(ctx.logger, 'info')
    const start = apply(ctx, config(join(home, 'refresh.json')))
    const authorizationUrl = await waitForAuthorizationUrl(infoSpy.mock.calls)
    await completeBrowserAuthorization(authorizationUrl)
    await start

    const [issued] = fixture.validAccessTokens()
    if (issued === undefined) throw new Error('expected an issued access token')
    fixture.revokeAccessToken(issued)

    const result = await ctx.tools.execute({
      signal: testToolSignal,
      callId: nextCallId(), name: 'mcp__secure__ping', arguments: {},
    })
    expect(result.isError).toBe(false)
    expect(textOf(result.content[0])).toBe('pong')
    // The refresh minted a new token; the revoked one stays revoked.
    expect(fixture.validAccessTokens()).not.toContain(issued)

    await ctx.fiber.dispose()
  }, 60_000)
})
