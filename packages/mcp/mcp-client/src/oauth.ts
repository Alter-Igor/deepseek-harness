/**
 * OAuth 2.1 authorization-code + PKCE client for streamable-http MCP servers.
 *
 * The Model Context Protocol SDK drives discovery (RFC 9728), dynamic client
 * registration (RFC 7591), token exchange, and refresh through the
 * {@link OAuthClientProvider} seam. This module supplies the
 * application-specific half of that seam for one MCP server: a durable token
 * and client-information store, the PKCE code verifier and CSRF state, the
 * local redirect callback server, and best-effort browser opening.
 *
 * Interactive flow: the transport's first request receives a 401 challenge;
 * the SDK calls {@link DshOAuthClientProvider.redirectToAuthorization} with
 * the authorization URL and blocks. The provider logs the URL, opens the
 * browser, and waits on the configured redirect URL for the authorization
 * code. The SDK then returns `REDIRECT` and the transport throws
 * `UnauthorizedError`; the connection supervisor exchanges the captured code
 * through `transport.finishAuth(code)` and retries the attempt. Tokens are
 * persisted, so later starts authenticate without user interaction and the
 * SDK refreshes expired access tokens from the stored refresh token.
 *
 * @module
 */

import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { spawn } from 'node:child_process'
import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { dirname, resolve } from 'node:path'
import { z } from 'zod'
import type { OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js'
import {
  OAuthClientInformationSchema,
  OAuthTokensSchema,
  type OAuthClientInformationMixed,
  type OAuthClientMetadata,
  type OAuthTokens,
} from '@modelcontextprotocol/sdk/shared/auth.js'
import { MAX_TIMER_DELAY_MS } from '@deepseek-ai/dsh-timeout'
import { dshHomePath, expandHomePath } from '@deepseek-ai/dsh-home-paths'

/** How long the browser authorization may take before the attempt gives up (ms). */
export const DEFAULT_AUTHORIZATION_TIMEOUT_MS = 300_000

/** Bind retries when the callback port is transiently held; the final error is still loud. */
const CALLBACK_BIND_RETRY_ATTEMPTS = 10
const CALLBACK_BIND_RETRY_DELAY_MS = 100

/** Minimal logger surface the provider needs; `ctx.logger` satisfies it. */
export interface OAuthLogger {
  info(message: string): void
  warn(message: string): void
  error(message: string): void
}

/** Raw `oauth` config from cordis.yml, validated by {@link resolveOAuthConfig}. */
export interface OAuthConfig {
  /** OAuth 2.1 client identifier, pre-registered with the authorization server or used for dynamic registration. */
  clientId: string
  /** Local loopback redirect URI where the authorization server sends the code; must include an explicit port. */
  redirectUrl: string
  /** Space-separated OAuth scopes to request; omission uses the server's default scope set. */
  scope?: string
  /** Token store file; defaults to `<dshHome>/mcp-oauth/<serverName>.json` under the harness home. */
  tokenFile?: string
  /** How long to wait for the user to complete authorization in the browser, in milliseconds (default 300000). */
  authorizationTimeoutMs?: number
}

/** Fully resolved OAuth configuration captured at plugin load. */
export interface ResolvedOAuthConfig {
  clientId: string
  /** Validated loopback callback URL the provider binds its callback server to. */
  redirectUrl: URL
  scope?: string
  /** Absolute token store path. */
  tokenFile: string
  authorizationTimeoutMs: number
}

/** The subset of the token store the provider persists and reloads. */
interface OAuthStore {
  clientInformation?: OAuthClientInformationMixed | undefined
  tokens?: OAuthTokens | undefined
  /** Fingerprint of the oauth identity this client was registered under; see {@link clientFingerprint}. */
  clientFingerprint?: string | undefined
}

const OAuthStoreSchema = z.object({
  clientInformation: OAuthClientInformationSchema.optional(),
  tokens: OAuthTokensSchema.optional(),
  clientFingerprint: z.string().optional(),
})

/**
 * Deterministic fingerprint of the oauth identity a stored client was
 * registered under. A store whose fingerprint differs from the current config
 * is discarded at load, so a stale dynamically-registered client can never
 * reach the authorization endpoint and fail with "unknown client".
 *
 * @param clientId - The configured OAuth client identifier.
 * @param redirectUrl - The configured callback URL.
 * @returns A stable hex digest of the identity pair.
 */
function clientFingerprint(clientId: string, redirectUrl: URL): string {
  return createHash('sha256').update(`${clientId}\n${redirectUrl.toString()}`).digest('hex')
}

/** Page served at the callback so the user knows the flow finished. */
const AUTHORIZATION_COMPLETE_HTML =
  '<!doctype html><html><head><meta charset="utf-8"><title>Authorization complete</title></head>' +
  '<body><h1>Authorization complete</h1><p>You can close this tab and return to DeepSeek Harness.</p></body></html>'

/**
 * Resolve raw `oauth` config into the frozen policy the provider runs.
 * Misconfiguration fails the plugin instance at load, mirroring
 * {@link resolveReconnectPolicy}.
 *
 * @param raw - Raw `oauth` config from cordis.yml.
 * @param path - Diagnostic prefix naming the config location in thrown messages.
 * @param serverName - The MCP server namespace, used for the default token store name.
 * @returns The frozen resolved OAuth configuration.
 */
export function resolveOAuthConfig(raw: OAuthConfig, path: string, serverName: string): ResolvedOAuthConfig {
  if (raw.clientId.trim() === '') throw new Error(`${path}.clientId must not be empty`)
  let redirectUrl: URL
  try {
    redirectUrl = new URL(raw.redirectUrl)
  } catch {
    throw new Error(`${path}.redirectUrl must be a valid URL, got "${raw.redirectUrl}"`)
  }
  if (redirectUrl.protocol !== 'http:') {
    throw new Error(`${path}.redirectUrl must use http on a loopback host — the harness serves the callback locally, got "${raw.redirectUrl}"`)
  }
  const host = redirectUrl.hostname
  if (host !== '127.0.0.1' && host !== 'localhost' && host !== '[::1]') {
    throw new Error(`${path}.redirectUrl must use a loopback host (127.0.0.1, localhost, or [::1]), got "${host}"`)
  }
  if (redirectUrl.port === '') {
    throw new Error(`${path}.redirectUrl must include an explicit port, e.g. http://127.0.0.1:40123/callback`)
  }
  const authorizationTimeoutMs = raw.authorizationTimeoutMs ?? DEFAULT_AUTHORIZATION_TIMEOUT_MS
  if (!Number.isFinite(authorizationTimeoutMs) || authorizationTimeoutMs <= 0 || authorizationTimeoutMs > MAX_TIMER_DELAY_MS) {
    throw new Error(`${path}.authorizationTimeoutMs must be a positive finite number no greater than ${MAX_TIMER_DELAY_MS}`)
  }
  return Object.freeze({
    clientId: raw.clientId,
    redirectUrl,
    tokenFile: raw.tokenFile !== undefined ? resolve(expandHomePath(raw.tokenFile)) : dshHomePath('mcp-oauth', `${serverName}.json`),
    authorizationTimeoutMs,
    ...(raw.scope !== undefined ? { scope: raw.scope } : {}),
  })
}

/**
 * Load the persisted store, degrading to an empty store when the file is
 * absent or unreadable so the user can simply re-authorize. A corrupt store
 * is logged, never trusted.
 *
 * @param tokenFile - Absolute path of the JSON store.
 * @param logger - Logger for degradation warnings.
 * @returns The validated store contents.
 */
async function loadStore(tokenFile: string, logger: OAuthLogger): Promise<OAuthStore> {
  try {
    const parsed = OAuthStoreSchema.safeParse(JSON.parse(await readFile(tokenFile, 'utf8')))
    if (!parsed.success) {
      logger.warn(`mcp-client oauth: token store ${tokenFile} is invalid — starting unauthenticated; the next authorization overwrites it`)
      return {}
    }
    return parsed.data
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return {}
    logger.warn(`mcp-client oauth: could not read token store ${tokenFile}: ${String(error)} — starting unauthenticated`)
    return {}
  }
}

/**
 * OAuth 2.1 authorization-code + PKCE provider for one MCP server.
 *
 * Persists client information and tokens to the configured JSON store with an
 * atomic temp-file + rename write, and owns the interactive authorization
 * wait. One provider serves all transport generations of its plugin instance;
 * {@link takePendingCode} hands the captured authorization code to the
 * connection supervisor exactly once.
 */
export class DshOAuthClientProvider implements OAuthClientProvider {
  readonly redirectUrl: URL
  #store: OAuthStore
  #logger: OAuthLogger
  #label: string
  #tokenFile: string
  #timeoutMs: number
  #scope: string | undefined
  #openBrowser: (url: string) => void
  #fingerprint: string
  #authAbort: AbortController = new AbortController()
  #server: Server | undefined
  #codeVerifier: string | undefined
  #state: string | undefined
  #pendingCode: string | undefined

  /**
   * @param oauth - Resolved OAuth configuration from {@link resolveOAuthConfig}.
   * @param store - The loaded persistent store; use {@link createOAuthProvider} for construction.
   * @param logger - Logger used for authorization-required and degradation messages.
   * @param label - Diagnostic prefix, typically `mcp-client(<serverName>)`.
   * @param openBrowser - Best-effort browser opener; defaults to the platform command.
   */
  constructor(
    oauth: ResolvedOAuthConfig,
    store: OAuthStore,
    logger: OAuthLogger,
    label: string,
    openBrowser: (url: string) => void = defaultOpenBrowser,
  ) {
    this.redirectUrl = oauth.redirectUrl
    this.#store = store
    this.#logger = logger
    this.#label = label
    this.#tokenFile = oauth.tokenFile
    this.#timeoutMs = oauth.authorizationTimeoutMs
    this.#scope = oauth.scope
    this.#openBrowser = openBrowser
    this.#fingerprint = clientFingerprint(oauth.clientId, oauth.redirectUrl)
  }

  /** Static client metadata used for dynamic registration (RFC 7591). */
  get clientMetadata(): OAuthClientMetadata {
    return {
      redirect_uris: [this.redirectUrl.toString()],
      grant_types: ['authorization_code'],
      token_endpoint_auth_method: 'none',
      ...(this.#scope !== undefined ? { scope: this.#scope } : {}),
    }
  }

  /** Fresh CSRF state for each authorization attempt; validated at the callback. */
  state(): string {
    this.#state = randomBytes(16).toString('hex')
    return this.#state
  }

  /** Registered client information, or undefined before the first registration. */
  clientInformation(): OAuthClientInformationMixed | undefined {
    return this.#store.clientInformation
  }

  /** Persist the client information returned by dynamic registration, bound to the current oauth identity. */
  async saveClientInformation(clientInformation: OAuthClientInformationMixed): Promise<void> {
    this.#store.clientInformation = clientInformation
    this.#store.clientFingerprint = this.#fingerprint
    await this.#persist()
  }

  /** Stored tokens, or undefined before the first successful authorization. */
  tokens(): OAuthTokens | undefined {
    return this.#store.tokens
  }

  /** Persist the tokens returned by the authorization or refresh exchange. */
  async saveTokens(tokens: OAuthTokens): Promise<void> {
    this.#store.tokens = tokens
    await this.#persist()
  }

  /** Remember the PKCE code verifier the SDK generated for this attempt. */
  saveCodeVerifier(codeVerifier: string): void {
    this.#codeVerifier = codeVerifier
  }

  /** The PKCE code verifier saved by {@link saveCodeVerifier}. */
  codeVerifier(): string {
    if (this.#codeVerifier === undefined) {
      throw new Error('mcp-client oauth: PKCE code verifier requested before it was saved')
    }
    return this.#codeVerifier
  }

  /**
   * Start the interactive authorization: log the URL, best-effort open the
   * browser, and block until the authorization code arrives at the redirect
   * URL or the wait times out, is aborted by disposal, or fails.
   *
   * @param authorizationUrl - The authorization endpoint URL the SDK built.
   */
  async redirectToAuthorization(authorizationUrl: URL): Promise<void> {
    if (this.#server !== undefined) {
      throw new Error('mcp-client oauth: an authorization is already in progress')
    }
    this.#logger.info(`${this.#label}: authorization required — open this URL in your browser and grant access: ${authorizationUrl}`)
    this.#openBrowser(authorizationUrl.toString())
    this.#pendingCode = await this.#waitForCallback()
  }

  /** Drop persisted credentials the SDK determined are invalid, per scope. */
  async invalidateCredentials(scope: 'all' | 'client' | 'tokens' | 'verifier' | 'discovery'): Promise<void> {
    if (scope === 'all' || scope === 'client') this.#store.clientInformation = undefined
    if (scope === 'all' || scope === 'tokens') this.#store.tokens = undefined
    if (scope === 'all' || scope === 'verifier') this.#codeVerifier = undefined
    this.#state = undefined
    this.#pendingCode = undefined
    await this.#persist()
  }

  /**
   * Take the authorization code captured by the completed callback, clearing
   * it so a failed exchange cannot loop. The connection supervisor calls this
   * before `transport.finishAuth(code)`.
   *
   * @returns The captured code, or undefined when no callback completed.
   */
  takePendingCode(): string | undefined {
    const code = this.#pendingCode
    this.#pendingCode = undefined
    return code
  }

  /**
   * Abort any pending authorization wait and close the callback server.
   * Idempotent; safe to call on every plugin teardown.
   */
  dispose(): void {
    this.#authAbort.abort()
    this.#codeVerifier = undefined
    this.#state = undefined
    this.#pendingCode = undefined
  }

  /** Persist the store atomically; a persistence failure is logged, never fatal to the session. */
  async #persist(): Promise<void> {
    try {
      await mkdir(dirname(this.#tokenFile), { recursive: true })
      const staging = `${this.#tokenFile}.${process.pid}.${randomUUID()}.tmp`
      await writeFile(staging, JSON.stringify(this.#store), { mode: 0o600 })
      await chmod(staging, 0o600)
      await rename(staging, this.#tokenFile)
    } catch (error) {
      this.#logger.error(`mcp-client oauth: could not persist token store ${this.#tokenFile}: ${String(error)}`)
    }
  }

  /** Serve the redirect URL until a valid callback arrives, times out, or is aborted. */
  #waitForCallback(): Promise<string> {
    return new Promise<string>((resolvePromise, rejectPromise) => {
      const redirect = this.redirectUrl
      let settled = false
      // Captured handles: settle closes over the holder so the timer can be
      // created as a const after it (its callback only fires asynchronously,
      // after the executor returns); the server is owned by `this.#server`.
      const pending: { timer?: NodeJS.Timeout } = {}
      const onAbort = (): void => {
        settle(new Error('mcp-client oauth: authorization aborted — the plugin was disposed or reloaded'))
      }
      const settle = (outcome: string | Error): void => {
        /* v8 ignore next 2 -- defensive double-settle guard; the racing abort/finish pair is not deterministically testable */
        if (settled) return
        settled = true
        clearTimeout(pending.timer)
        this.#authAbort.signal.removeEventListener('abort', onAbort)
        // closeAllConnections forces keep-alive callbacks to end so the close
        // completes promptly and a new authorization can rebind the port.
        this.#server?.close()
        this.#server?.closeAllConnections()
        this.#server = undefined
        if (outcome instanceof Error) rejectPromise(outcome)
        else resolvePromise(outcome)
      }
      this.#authAbort.signal.addEventListener('abort', onAbort, { once: true })
      const server = createServer((req, res) => {
        /* v8 ignore start -- node:http always sets req.url to a parseable string; the `?? '/'` fallback and catch are unreachable */
        let requestUrl: URL
        try {
          requestUrl = new URL(req.url ?? '/', redirect)
        } catch {
          res.writeHead(400).end('Bad request')
          return
        }
        /* v8 ignore stop */
        if (requestUrl.pathname !== redirect.pathname) {
          res.writeHead(404).end('Not found')
          return
        }
        if (req.method !== 'GET') {
          res.writeHead(405).end('Method not allowed')
          return
        }
        const error = requestUrl.searchParams.get('error')
        const code = requestUrl.searchParams.get('code')
        const state = requestUrl.searchParams.get('state')
        if (error !== null) {
          // Respond before settling: settle tears the server down and would
          // otherwise destroy the in-flight response socket.
          res.writeHead(400).end('Authorization failed')
          res.on('finish', () => {
            settle(new Error(`mcp-client oauth: authorization failed: ${error}`))
          })
          return
        }
        if (code === null || state !== this.#state) {
          res.writeHead(400).end('Invalid authorization response')
          res.on('finish', () => {
            settle(new Error('mcp-client oauth: authorization callback rejected — missing or mismatched state'))
          })
          return
        }
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(AUTHORIZATION_COMPLETE_HTML)
        res.on('finish', () => {
          settle(code)
        })
      })
      this.#server = server
      let bindAttempts = 0
      server.on('error', (error: NodeJS.ErrnoException) => {
        // A transient EADDRINUSE (another process or test server briefly
        // holding the configured port) is retried a bounded number of times;
        // any other error, or exhaustion, settles with the loud message.
        if (error.code === 'EADDRINUSE' && bindAttempts < CALLBACK_BIND_RETRY_ATTEMPTS) {
          bindAttempts += 1
          setTimeout(() => {
            if (settled) return
            server.listen(Number(redirect.port), redirect.hostname.replace(/^\[|\]$/g, ''))
          }, CALLBACK_BIND_RETRY_DELAY_MS)
          return
        }
        settle(
          new Error(
            error.code === 'EADDRINUSE'
              ? 'mcp-client oauth: the callback port is already in use — configure a unique oauth.redirectUrl port per server'
              : `mcp-client oauth: callback server failed: ${String(error)}`,
          ),
        )
      })
      server.listen(Number(redirect.port), redirect.hostname.replace(/^\[|\]$/g, ''))
      const timer = setTimeout(() => {
        settle(new Error(`mcp-client oauth: authorization timed out after ${this.#timeoutMs}ms — reload the plugin to retry`))
      }, this.#timeoutMs)
      // The listening callback server keeps the process alive while waiting;
      // the timer itself must not extend teardown.
      timer.unref()
      pending.timer = timer
    })
  }
}

/**
 * Create an OAuth provider for one MCP server, loading any persisted
 * credentials from the configured token store.
 *
 * @param oauth - Resolved OAuth configuration.
 * @param logger - Logger used for authorization-required and degradation messages.
 * @param label - Diagnostic prefix, typically `mcp-client(<serverName>)`.
 * @param openBrowser - Best-effort browser opener override (tests inject a no-op).
 * @returns The ready provider.
 */
export async function createOAuthProvider(
  oauth: ResolvedOAuthConfig,
  logger: OAuthLogger,
  label: string,
  openBrowser: (url: string) => void = defaultOpenBrowser,
): Promise<DshOAuthClientProvider> {
  const store = await loadStore(oauth.tokenFile, logger)
  // A stored client is only trusted when it was registered under the current
  // oauth identity; a changed clientId or redirectUrl (or a pre-fingerprint
  // store) discards it and its tokens so the next connect re-registers.
  const fingerprint = clientFingerprint(oauth.clientId, oauth.redirectUrl)
  if (store.clientInformation !== undefined && store.clientFingerprint !== fingerprint) {
    logger.warn('mcp-client oauth: stored client was registered under a different oauth configuration — discarding it and its tokens; the next connect re-registers and re-authorizes')
    store.clientInformation = undefined
    store.tokens = undefined
    store.clientFingerprint = undefined
  }
  return new DshOAuthClientProvider(oauth, store, logger, label, openBrowser)
}

/**
 * Platform command for opening a URL in the default browser. The platform is
 * an explicit parameter so every branch is covered regardless of the host.
 *
 * @param url - The URL to open.
 * @param platform - The operating system to select for; defaults to the current platform.
 * @returns The command and its arguments.
 */
export function openCommandForPlatform(url: string, platform: NodeJS.Platform = process.platform): [string, string[]] {
  if (platform === 'win32') return ['cmd', ['/c', 'start', '', url]]
  if (platform === 'darwin') return ['open', [url]]
  return ['xdg-open', [url]]
}

/**
 * Best-effort browser open. Failures are swallowed: the authorization URL is
 * always logged by {@link DshOAuthClientProvider.redirectToAuthorization} as
 * the reliable fallback.
 *
 * @param url - The authorization URL to open.
 */
function defaultOpenBrowser(url: string): void {
  const [command, args] = openCommandForPlatform(url)
  const child = spawn(command, args, { stdio: 'ignore' })
  child.on('error', () => {
    /* best-effort: the logged URL remains the fallback */
  })
}
