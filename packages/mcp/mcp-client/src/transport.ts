/**
 * Transport factory: creates the appropriate MCP transport based on the
 * plugin's resolved config. Stdio spawns a child process (with credential
 * scrubbing); Streamable HTTP connects to a URL.
 *
 * @module
 */

import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js'
import type { OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import { scrubbedParentEnv } from '@deepseek-ai/dsh-subprocess'
import type { Config } from './index.ts'

/**
 * The subprocess seam's scrubbed parent env (credential-shaped and stale
 * `DSH_*` names dropped), plus the spec's explicit env. The MCP SDK owns the
 * actual spawn, so this transport shares the scrub definition rather than the
 * spawn path.
 */
function buildChildEnv(extra: Record<string, string>): Record<string, string> {
  return { ...scrubbedParentEnv(), ...extra }
}

/**
 * A streamable-http transport that can exchange a captured authorization code
 * for tokens (the SDK's `finishAuth`, driven after the interactive flow).
 */
export interface FinishAuthTransport {
  finishAuth(authorizationCode: string): Promise<void>
}

/**
 * Narrow a transport to the {@link FinishAuthTransport} surface. Only the
 * SDK's streamable-http transport implements it, so this is a capability
 * probe, not a cast.
 *
 * @param transport - Any MCP transport.
 * @returns Whether the transport can exchange an authorization code.
 */
export function isAuthCapable(transport: Transport): transport is Transport & FinishAuthTransport {
  return typeof (transport as Transport & Partial<FinishAuthTransport>).finishAuth === 'function'
}

/**
 * Create an MCP transport from the resolved plugin config.
 *
 * @param config - Resolved plugin config discriminated on `transport`.
 * @param oauthProvider - OAuth client provider for streamable-http servers, when configured.
 * @returns A connected-ready MCP Transport (stdio or Streamable HTTP).
 */
export function createTransport(config: Config, oauthProvider?: OAuthClientProvider): Transport {
  switch (config.transport) {
    case 'stdio':
      return new StdioClientTransport({
        command: config.command,
        args: config.args,
        env: buildChildEnv(config.env),
        cwd: config.cwd,
      })
    case 'streamable-http':
      // The MCP SDK's StreamableHTTPClientTransport has optional callback
      // properties typed without `| undefined` (exactOptionalPropertyTypes
      // mismatch with the Transport interface); the SDK constructed the
      // object, so the cast records only that widening.
      return new StreamableHTTPClientTransport(
        new URL(config.url),
        {
          requestInit: { headers: config.headers },
          ...(oauthProvider !== undefined ? { authProvider: oauthProvider } : {}),
        },
      ) as Transport
  }
}
