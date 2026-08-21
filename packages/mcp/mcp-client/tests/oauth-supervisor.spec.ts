/**
 * Spec-level supervisor coverage for dsh-mcp-client OAuth 2.1: the plugin
 * composition against the local OAuth fixture through the REAL MCP SDK,
 * exercising the connection supervisor's finishAuth retry, the exchange
 * failure recovery path, and the transport authProvider wiring. The e2e
 * suite covers the same flows at the composition level; this file exists so
 * the per-file coverage gate sees them. All keyless and local.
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
import { createTransport, isAuthCapable } from '@deepseek-ai/dsh-mcp-client/src/transport.ts'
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
  return CallId(`oauth-supervisor-${++callSeq}`)
}

/** Wait until the log spy carries `count` distinct authorization URLs. */
async function waitForAuthorizationUrls(calls: unknown[][], count: number): Promise<string[]> {
  const urls: string[] = []
  for (let attempt = 0; attempt < 300; attempt++) {
    for (const call of calls) {
      const first = call[0]
      const message = typeof first === 'string' ? first : ''
      const match = message.match(/https?:\/\/\S+/)
      if (match !== null && message.includes('authorization required') && !urls.includes(match[0])) {
        urls.push(match[0])
      }
    }
    if (urls.length >= count) return urls
    await sleep(20)
  }
  throw new Error(`only ${urls.length}/${count} authorization URLs were logged`)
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

describe('mcp-client OAuth supervisor (spec lane)', () => {
  let fixture: OAuthFixture
  let home: string
  let port: number

  beforeAll(async () => {
    fixture = await startOAuthFixture()
    home = await mkdtemp(join(tmpdir(), 'mcp-oauth-supervisor-'))
    port = await freePort()
  }, 30_000)

  afterAll(async () => {
    await rm(home, { recursive: true, force: true })
    await fixture.close()
  }, 30_000)

  function config(tokenFile = join(home, 'tokens.json'), reconnect?: Config['reconnect']): Config {
    return {
      transport: 'streamable-http',
      serverName: 'secure',
      url: fixture.mcpUrl,
      headers: {},
      oauth: {
        clientId: 'supervisor-client',
        redirectUrl: `http://127.0.0.1:${port}/callback`,
        tokenFile,
        authorizationTimeoutMs: 60_000,
      },
      toolCallTimeoutMs: 30_000,
      failOnStartupError: false,
      ...(reconnect !== undefined ? { reconnect } : {}),
    }
  }

  it('registers tools after the interactive authorization through apply', async () => {
    const ctx = await mountRegistry()
    const infoSpy = vi.spyOn(ctx.logger, 'info')
    const start = apply(ctx, config())
    const [authorizationUrl] = await waitForAuthorizationUrls(infoSpy.mock.calls, 1)
    await completeBrowserAuthorization(authorizationUrl as string)
    await start

    const names = ctx.tools.schemas().map(schema => schema.name)
    expect(names).toContain('mcp__secure__ping')

    const result = await ctx.tools.execute({
      signal: testToolSignal,
      callId: nextCallId(), name: 'mcp__secure__ping', arguments: {},
    })
    expect(result.isError).toBe(false)
    expect(textOf(result.content[0])).toBe('pong')

    await ctx.fiber.dispose()
  }, 60_000)

  it('recovers through the reconnect loop after a failed token exchange', async () => {
    const ctx = await mountRegistry()
    try {
      const infoSpy = vi.spyOn(ctx.logger, 'info')
      const errorSpy = vi.spyOn(ctx.logger, 'error')
      fixture.failNextTokenExchange()
      const start = apply(ctx, config(join(home, 'recovery.json'), { initialDelayMs: 50, maxDelayMs: 200 }))

      // First authorization completes, but the exchange fails with HTTP 500.
      const [firstUrl] = await waitForAuthorizationUrls(infoSpy.mock.calls, 1)
      await completeBrowserAuthorization(firstUrl as string)

      // The supervisor retries nothing after the failed exchange and the
      // reconnect loop drives a fresh authorization.
      const urls = await waitForAuthorizationUrls(infoSpy.mock.calls, 2)
      await completeBrowserAuthorization(urls[1] as string)
      await start

      await vi.waitFor(() => {
        const names = ctx.tools.schemas().map(schema => schema.name)
        expect(names).toContain('mcp__secure__ping')
      })
      expect(errorSpy.mock.calls.some(call => String(call[0] ?? '').includes('OAuth token exchange failed'))).toBe(true)
    } finally {
      await ctx.fiber.dispose()
    }
  }, 60_000)

  it('narrows the auth-capable transport to streamable-http only', () => {
    const stdio = createTransport({
      transport: 'stdio',
      serverName: 's',
      command: 'echo',
      args: [],
      env: {},
      cwd: '',
      toolCallTimeoutMs: 1000,
      failOnStartupError: false,
    })
    expect(isAuthCapable(stdio)).toBe(false)
  })
})
