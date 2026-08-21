# Agent Note: MCP client OAuth 2.1 — authorization-code + PKCE for streamable-http servers

Status: implemented

[English](2026-08-21-mcp-client-oauth-pkce.md) | 中文

## Problem

需要 OAuth 的 MCP 服务器（[MCP 授权规范](https://modelcontextprotocol.io/specification/draft/basic/authorization)，基于 OAuth 2.1）会以 401 `WWW-Authenticate` 头发起质询，并要求 RFC 9728 受保护资源发现、RFC 8414 授权服务器发现、RFC 7591 动态客户端注册以及带 S256 的授权码 + PKCE 流程。[MCP 客户端插件](2026-07-07-mcp-client-plugin.zh.md)此前仅用静态 `headers` 连接 streamable-http 服务器，因此符合规范的 OAuth 服务器永远无法连通——SDK 的 `OAuthClientProvider` 接缝没有接入任何实现，传输层对每个请求都报出 `UnauthorizedError`。

## Decision

streamable-http 配置新增可选的 `oauth` 块：`clientId`、`redirectUrl`、`scope?`、`tokenFile?`、`authorizationTimeoutMs?`。配置存在时，`createTransport` 以 `authProvider` 设为 `DshOAuthClientProvider`（[`src/oauth.ts`](../../../../packages/mcp/mcp-client/src/oauth.ts)）来构造 `StreamableHTTPClientTransport`。锁定版本 SDK（^1.12.0，实际解析 1.29.0）已经内置完整客户端——发现、动态注册、PKCE 交换与刷新——provider 只提供应用侧的一半：持久化存储、CSRF state 与 code verifier、本地回调服务器以及打开浏览器。

### 交互式流程，由连接 supervisor 完成

遇到 401 质询时，SDK 调用 `provider.redirectToAuthorization(authorizationUrl)`。provider 记录授权 URL 并尽力打开默认浏览器（`open`/`xdg-open`/`start`，与 `native-path-opener` 的先例一致），然后在绑定到 `oauth.redirectUrl`（带显式端口的回环 `http`）的本地回调服务器上阻塞，校验 CSRF state 并捕获授权码。随后 SDK 返回 `REDIRECT`，传输层抛出 `UnauthorizedError`——这正是文档记载的交互式模式；`transport.finishAuth(authorizationCode)` 就是为此而存在的，用于事后交换授权码。连接 supervisor 的连接尝试捕获该错误，用 `provider.takePendingCode()` 调用 `finishAuth`，并以全新传输层重试该次尝试一次。交换失败则不再重试，转入常规重连循环，因此被拒绝的授权不会导致浏览器流程循环。

### 持久化 token 存储

token 与已注册客户端信息持久化在 `oauth.tokenFile`（默认 [harness 主目录](../../../../packages/util/home-paths/README.zh.md)下的 `<dshHome>/mcp-oauth/<serverName>.json`），以原子方式（临时文件 + rename）写入，权限 0600，并在加载时做 schema 校验——损坏的存储会降级为未认证并发出警告。已存储的客户端带有其注册时所依据的 oauth 身份（`clientId` + `redirectUrl`）指纹；指纹与当前配置不一致的存储——或指纹出现前的旧存储——会在加载时丢弃该客户端及其 token，因此过期的动态注册客户端绝不会到达授权端点。重启与 HMR 重连直接从已存储 token 认证，无需用户交互；过期的访问 token 通过 SDK 的 `refreshAuthorization` 刷新；刷新被拒绝（`invalid_grant`）时触发 SDK 的 `invalidateCredentials` 恢复路径，丢弃已存储 token 并重新运行交互式流程。

### 约束

`oauth.redirectUrl` 必须是回环主机（`127.0.0.1`、`localhost` 或 `[::1]`）上的 `http` URL 且带显式端口，以便回调服务器绑定它、动态注册声明它；预先注册的客户端必须与之完全匹配。流程为公共客户端 PKCE（`token_endpoint_auth_method: 'none'`，无客户端密钥）且仅限授权码。每个服务器一个回调端口：每个需要 OAuth 的服务器都要配置互不相同的 `oauth.redirectUrl` 端口。浏览器必须能访问回调，因此 harness 与浏览器需运行在同一台机器上。授权等待受 `oauth.authorizationTimeoutMs`（默认 300000）约束，插件 dispose（资源释放）时中止。

## Testing

全部为无密钥的本地覆盖，针对规范忠实的 fixture（[`tests/oauth-fixture-server.ts`](../../../../packages/mcp/mcp-client/tests/oauth-fixture-server.ts)），它提供 RFC 9728/8414 元数据、RFC 7591 注册、做 PKCE 校验（S256 verifier 检查）的 token 端点、refresh-token 授权，以及带认证门的无状态 MCP 端点：

- 单元——配置解析与拒绝场景；存储持久化、重载与损坏降级；CSRF state 与 code verifier 处理；回调成功、state 不匹配、授权错误、超时、dispose 中止、进行中守卫与端口冲突。
- SDK 集成——针对真实 SDK 客户端的发现 → 注册 → 授权 → `finishAuth` → 连接；访问 token 过期后的刷新路径；驱动全新授权的 invalid-grant 恢复。
- E2E 组合——通过挂载了 registry 的 `apply` 运行插件：交互式授权、工具注册与执行、持久化 token 重启不再授权、以及 fixture 吊销访问 token 后的透明刷新。

## Alternatives considered

- **机器到机器授权**——SDK 内置现成的 `ClientCredentialsProvider` 与 `PrivateKeyJwtProvider`；暂缓实现，因为目标是面向用户的交互式流程，且 M2M 授权需要自己的配置面与作用域语义。
- **通过 `ctx.subprocess` 打开浏览器**——会把插件耦合到 subprocess 能力服务；改为由 provider 记录授权 URL（可靠的回退方案）并尽力 spawn 平台打开命令，opener 可注入以便测试。
- **操作系统钥匙串 token 存储**——harness 没有钥匙串设施；harness 主目录下的明文 0600 JSON 存储与 attachments、skills、settings 的放置一致，权衡已作为限制记录。
- **仅支持预先注册的客户端**——没有预置 client id 的服务器必须走动态注册；两条路径通过同一 provider 生效，因为首次注册后 `clientInformation` 会被持久化。

## Consequences

需要 OAuth 的 MCP 服务器可通过标准交互式流程连通，持久化存储让重启与 HMR 重连静默完成。仅当授权等待期间，provider 才会为每个 OAuth 服务器运行一个本地回调服务器，受授权超时约束并在 dispose 时拆除。流程仅限交互式，因此对 OAuth 服务器的无头自动化仍需要一个浏览器步骤；token 以明文落盘；OAuth 元数据发现每次授权都会重新执行（无缓存发现状态）；"需要授权"消息是 harness UI 中用户可见的日志行。
