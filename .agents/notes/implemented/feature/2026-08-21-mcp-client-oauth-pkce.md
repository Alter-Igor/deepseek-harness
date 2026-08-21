# Agent Note: MCP client OAuth 2.1 — authorization-code + PKCE for streamable-http servers

Status: implemented

English | [中文](2026-08-21-mcp-client-oauth-pkce.zh.md)

## Problem

OAuth-protected MCP servers (the [MCP authorization spec](https://modelcontextprotocol.io/specification/draft/basic/authorization), built on OAuth 2.1) challenge clients with a 401 `WWW-Authenticate` header and require RFC 9728 protected-resource discovery, RFC 8414 authorization-server discovery, RFC 7591 dynamic client registration, and the authorization-code + PKCE flow with S256. The [MCP client plugin](2026-07-07-mcp-client-plugin.md) connected streamable-http servers with static `headers` only, so a conforming OAuth server could never be reached — the SDK's `OAuthClientProvider` seam was wired to nothing, and the transport surfaced `UnauthorizedError` on every request.

## Decision

The streamable-http config gains an optional `oauth` block: `clientId`, `redirectUrl`, `scope?`, `tokenFile?`, `authorizationTimeoutMs?`. When present, `createTransport` constructs `StreamableHTTPClientTransport` with `authProvider` set to `DshOAuthClientProvider` ([`src/oauth.ts`](../../../../packages/mcp/mcp-client/src/oauth.ts)). The pinned SDK (^1.12.0, resolved 1.29.0) already ships the full client — discovery, dynamic registration, PKCE exchange, and refresh — and the provider supplies only the application-specific half: the durable store, CSRF state and code verifier, the local callback server, and browser opening.

### Interactive flow, completed by the connection supervisor

On a 401 challenge the SDK calls `provider.redirectToAuthorization(authorizationUrl)`. The provider logs the URL and best-effort opens the default browser (`open`/`xdg-open`/`start`, matching the `native-path-opener` precedent), then blocks on a local callback server bound to `oauth.redirectUrl` (loopback `http` with an explicit port), validating the CSRF state and capturing the authorization code. The SDK then returns `REDIRECT` and the transport throws `UnauthorizedError` — the documented interactive pattern; `transport.finishAuth(authorizationCode)` exists precisely to exchange the code afterwards. The connection supervisor's connect attempt catches that error, calls `finishAuth` with `provider.takePendingCode()`, and retries the attempt once with a fresh transport. A failed exchange retries nothing and falls into the ordinary reconnect loop, so a rejected grant cannot loop the browser.

### Durable token store

Tokens and registered client information persist in `oauth.tokenFile` (default `<dshHome>/mcp-oauth/<serverName>.json` under the [harness home](../../../../packages/util/home-paths/README.md)), written atomically (temp file + rename) with mode 0600, and schema-validated on load — a corrupt store degrades to unauthenticated with a warning. A stored client carries a fingerprint of the oauth identity (`clientId` + `redirectUrl`) it was registered under; a store whose fingerprint differs from the current config — or a pre-fingerprint store — discards the client and its tokens at load, so a stale dynamically-registered client never reaches the authorization endpoint. Restart and HMR reconnects authenticate from stored tokens without user interaction; an expired access token refreshes through the SDK's `refreshAuthorization`; a rejected refresh (`invalid_grant`) triggers the SDK's `invalidateCredentials` recovery, which drops the stored tokens and re-runs the interactive flow.

### Constraints

`oauth.redirectUrl` must be an `http` URL on a loopback host (`127.0.0.1`, `localhost`, or `[::1]`) with an explicit port, so the callback server can bind it and dynamic registration can declare it; a pre-registered client must match it exactly. The flow is public-client PKCE (`token_endpoint_auth_method: 'none'`, no client secret) and authorization-code only. One callback port per server: each OAuth-protected server needs a distinct `oauth.redirectUrl` port. The browser must reach the callback, so the harness and the browser run on the same machine. The authorization wait is bounded by `oauth.authorizationTimeoutMs` (default 300000) and aborted by plugin disposal.

## Testing

Keyless local coverage, all against a spec-honest fixture ([`tests/oauth-fixture-server.ts`](../../../../packages/mcp/mcp-client/tests/oauth-fixture-server.ts)) that serves RFC 9728/8414 metadata, RFC 7591 registration, a PKCE-validating token endpoint (S256 verifier check), refresh-token grants, and an auth-gated stateless MCP endpoint:

- Unit — config resolution and rejection cases; store persistence, reload, and corruption degradation; CSRF state and code-verifier handling; callback success, state mismatch, authorization error, timeout, disposal abort, in-progress guard, and port collision.
- SDK integration — discovery → registration → authorize → `finishAuth` → connect against the real SDK client; the refresh path after access-token expiry; invalid-grant recovery that drives a fresh authorization.
- E2E composition — the plugin through `apply` with a mounted registry: interactive authorization, tool registration and execution, persisted-token restart without re-authorization, and transparent refresh after the fixture revokes the access token.

## Alternatives considered

- **Machine-to-machine grants** — the SDK ships ready-made `ClientCredentialsProvider` and `PrivateKeyJwtProvider`; deferred because the target is the interactive user-facing flow, and M2M grants need their own config surface and scope semantics.
- **Browser open through `ctx.subprocess`** — would couple the plugin to the subprocess capability service; instead the provider logs the authorization URL (the reliable fallback) and best-effort spawns the platform open command, with a test-injectable opener.
- **OS keychain token storage** — no harness keychain facility exists; a plaintext mode-0600 JSON store under the harness home matches the placement of attachments, skills, and settings, and the trade-off is documented as a limitation.
- **Pre-registered clients only** — dynamic registration is required for servers without pre-provisioned client ids; both paths work through the same provider because `clientInformation` is persisted after the first registration.

## Consequences

OAuth-protected MCP servers become connectable through a standard interactive flow, and the durable store keeps restarts and HMR reconnects silent. The provider runs one local callback server per OAuth server only while an authorization is pending, bounded by the authorization timeout and torn down on disposal. The flow is interactive-only, so headless automation against OAuth servers still requires a browser step; tokens sit plaintext on disk; OAuth metadata discovery re-runs per authorization (no cached discovery state); the authorization-required message is a user-visible log line in the harness UI.
