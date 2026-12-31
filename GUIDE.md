# Envoy 外部鉴权接入指南

[安装与运行](README.md) · [公共接口](pkg.generated.mbti) · [传输接口](transport/pkg.generated.mbti)

- [接入已有的身份与权限服务](#接入已有的身份与权限服务)
- [Bearer 认证与上游身份](#bearer-认证与上游身份)
- [用已验证的 JWT 限制租户访问](#用已验证的-jwt-限制租户访问)
- [查询外部权限服务](#查询外部权限服务)
- [让 Envoy 路由指定权限](#让-envoy-路由指定权限)
- [按业务客户端证书授权](#按业务客户端证书授权)
- [验证网关与鉴权服务的连接](#验证网关与鉴权服务的连接)
- [在策略就绪后接收流量](#在策略就绪后接收流量)
- [在线更新授权策略](#在线更新授权策略)
- [用 Prometheus 观察鉴权结果](#用-prometheus-观察鉴权结果)
- [将鉴权事件关联到分布式追踪](#将鉴权事件关联到分布式追踪)
- [运行订单示例](#运行订单示例)

## 接入已有的身份与权限服务

下面的函数接收项目已有的凭据验证和权限检查函数。身份取自验证结果，上游使用 `x-authenticated-user` 读取该身份。

```moonbit
async fn run_gateway_policy(
  authenticate : (String) -> String?,
  permitted : (String, String, String) -> Bool,
) -> Unit {
  let service = @authz.Service::new(
    req => {
      guard req.headers.get("authorization") is Some(credential) else { return Deny(401) }
      guard authenticate(credential) is Some(user) else { return Deny(401) }
      guard permitted(user, req.http_method, req.path) else { return Deny(403) }
      Allow([("x-authenticated-user", user)])
    },
    allowed_headers=["authorization"],
    identity_headers=["x-authenticated-user"],
  )
  @transport.serve(service, host="127.0.0.1", port=19001)
}
```

## Bearer 认证与上游身份

当订单服务只需要用户身份时，可以让网关在鉴权成功后移除原始 `Authorization` 头。下面的函数接收已经配置好策略的服务，并启用两项独立选项。策略通过 `allowed_headers=["authorization"]` 读取凭据，负责验证令牌并决定访问权限。

```moonbit
fn protect_orders(service : @authz.Service) -> @authz.Service raise @authz.BearerRealmError {
  service.with_bearer_challenge("orders").without_upstream_authorization()
}
```

- `with_bearer_challenge("orders")` 让 `Deny(401)` 携带一条 `WWW-Authenticate: Bearer realm="orders"`。权限不足的 403 和鉴权服务故障沿用各自的响应。`realm` 接受 1–128 个可打印 ASCII 字符，SDK 会转义双引号和反斜杠。重复设置时以后一个值为准。[RFC 6750 §3](https://datatracker.ietf.org/doc/html/rfc6750#section-3)
- `without_upstream_authorization()` 让 Envoy 在放行时移除整个 `Authorization` 请求头，适用于上游只消费 `x-authenticated-user` 等已验证身份的部署。仍需原始凭据的上游可以只启用前一项。两个方法均返回新的服务配置，`AsyncService` 提供相同的方法。[Envoy 响应字段](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto#envoy-v3-api-field-service-auth-v3-okhttpresponse-headers-to-remove) · [Bearer 验收结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/bearer-results.json)

### 从请求中提取 Bearer 令牌

在 `allowed_headers` 中选择 `authorization` 后，同步和异步策略都可以用 `request.bearer_token()` 提取令牌。它接受大小写混合的 Bearer 方案名和一个或多个 ASCII 空格，保留令牌的大小写与末尾的 `=`。字段缺失、使用其他认证方案或值不符合语法时返回 `None`。SDK 只从所选请求头读取令牌。[RFC 6750 §2.1](https://datatracker.ietf.org/doc/html/rfc6750#section-2.1) · [HTTP 认证方案名称](https://datatracker.ietf.org/doc/html/rfc9110#section-11.1)

```moonbit
fn bearer_subject(request : @authz.Request, verify : (String) -> String?) -> String? {
  request.bearer_token().bind(verify)
}
```

将项目现有的令牌验证函数传给 `verify`。订单示例用验证得到的用户判断访问权限，凭据缺失或验证失败返回 401，凭据有效但当前用户无权读取订单返回 403。[订单示例](examples/server/policy.mbt)

### 向 API 客户端返回结构化的 401 和 403

订单客户端可以根据 HTTP 状态决定提示用户登录或申请访问权限。用 `with_denial_problem` 给所需状态配置一份 RFC 9457 JSON 正文。同步和异步服务都支持这个方法。下面的示例为 401 提供一条操作提示，403 使用标准标题。[RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html#section-4.2.1)

```moonbit
fn order_denials(service : @authz.Service) -> @authz.Service raise @authz.DenialProblemError {
  service.with_denial_problem(401, detail="Provide an order access token.").with_denial_problem(403)
}
```

启用后的 GET 拒绝响应携带 `Content-Type: application/problem+json` 和 `Cache-Control: no-store`。其 `type` 为 `about:blank`，`status` 为实际 HTTP 状态码，`title` 为 `Unauthorized` 或 `Forbidden`。可选的 `detail` 是服务配置中的固定字符串，按 UTF-8 计最多 1024 字节。SDK 在配置时校验并序列化正文。两个状态分别配置，重复配置同一状态时使用最后一份内容。Bearer 服务可同时使用 `with_bearer_challenge` 在 401 上返回认证提示。

需要保留空正文时，可对同步或异步服务调用 `service.with_denial_no_store()`。这样 401 和 403 都会携带一条 `Cache-Control: no-store`，提醒客户端和共享缓存不要存储这次拒绝响应。该选项可与 Bearer 认证提示组合。运行 `moon run examples/server --target native -- bearer-no-store` 即可试用。

在两个终端分别运行 `moon run examples/server --target native -- problems` 和 `envoy -c verification/envoy.yaml`。以下两个请求分别触发 401 和 403，均由网关直接回复。

```sh
curl -i http://127.0.0.1:19000/tenants/acme/orders/1
curl -i -H 'Authorization: Bearer bob-demo' http://127.0.0.1:19000/tenants/acme/orders/1
```

该配置只作用于策略发出的拒绝。JWT 过滤器提前拦截和鉴权服务故障时的响应由网关生成。若部署设置了 `max_denied_response_body_bytes`，应为序列化后的完整 JSON 留足空间，截断会破坏正文。[示例服务](examples/server/main.mbt) · [Envoy 拒绝响应大小设置](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto#L337-L345)

### 用浏览器会话 cookie 鉴权

把 `cookie` 加入 `allowed_headers` 后，同步和异步策略都可调用 `request.cookie("orders_session")` 读取指定名称的值，再交给自己的会话存储验证有效期和用户身份。示例验证函数接收 cookie 原值，并在会话有效时返回用户。

```moonbit
fn session_subject(request : @authz.Request, verify : (String) -> String?) -> String? {
  request.cookie("orders_session").bind(verify)
}
```

名称区分大小写。目标名称重复、字段缺失或任何一对 cookie 的语法错误时返回 `None`；唯一的空值返回 `Some("")`。值中的等号、百分号编码和成对的双引号均原样保留。分号分隔各项，名称前可有 ASCII 空格或制表符。原始 gRPC 请求中重复的已选头仍按 SDK 的请求校验规则处理。[Cookie 字段语法](https://datatracker.ietf.org/doc/html/rfc6265#section-4.2.1)

运行 `moon run examples/server --target native -- session`。经示例网关访问订单时，`Cookie: orders_session=alice-session` 对应可读取该订单的本地演示用户。放行后，上游收到确认的身份；示例通过 `without_upstream_credentials(["cookie", "authorization"])` 移除整组 cookie 和原始认证头。业务上游若仍使用其他 cookie，请按部署需要配置清理范围。[订单示例](examples/server/main.mbt)

### 网关验证 API key 后移除上游凭据

有些请求同时携带 API key、浏览器 Cookie 和旧令牌。策略只需把用于认证的头加入 `allowed_headers`。用 `without_upstream_credentials` 单独列出放行后要从上游请求中删除的头。选择 `cookie` 会移除该字段中的所有 cookie，适用于上游可以舍弃整组 cookie 的服务。

```moonbit
fn consume_order_credentials(service : @authz.Service) -> @authz.Service raise @authz.CredentialHeaderError {
  service.without_upstream_credentials(["authorization", "cookie", "x-api-key", "x-orders-token"])
}
```

`Service` 和 `AsyncService` 都支持这一选项。内置名称为 `authorization`、`cookie` 和 `api-key`。此外最多可配置 16 个不同的自定义头，如 `x-api-key`、`x-orders-api-key`、`x-session-token`。自定义名称须以 `x-` 开头，以 `-api-key` 或 `-token` 结尾，最长 128 个字符，每段由小写 ASCII 字母或数字组成。连续连字符、`x-envoy-` 和 `x-forwarded-` 前缀、与已声明身份头重名的配置都会被拒绝。

重复调用会合并并去重，原服务配置保持有效。删除指令随成功的鉴权响应送达 Envoy。如果上游依赖这个行为，请在对应路由启用 ext_authz，保持 `failure_mode_allow: false`，并确保网关的 `decoder_header_mutation_rules` 允许删除所选字段。故障放行时，原始凭据可能到达上游。[Envoy v3 放行响应](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/service/auth/v3/external_auth.proto#L72-L87) · [Envoy 过滤器配置](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto)

运行 `moon run examples/server --target native -- credentials` 启动示例。经示例网关携带 `x-api-key: alice-demo` 读取 `/tenants/acme/orders/1` 时，上游通过 `x-authenticated-user` 获得确认的身份。[订单策略](examples/server/policy.mbt)

客户端使用 `api-key` 时，运行 `moon run examples/server --target native -- api-key`。该策略只用 `api-key` 认证，原有 `credentials` 模式只用 `x-api-key` 认证。两个示例都显式清除发往上游的这两种密钥头。使用 SDK 时可通过 `without_upstream_credentials(["api-key"])` 单独清除这个头。

同步或异步策略需要读取并清除同一批凭据时，可以一次声明这些头。下面的配置保留服务已有的可读请求头和清理规则，加入的凭据在放行时由 Envoy 从上游请求中移除。只需清除的其他头仍可用 `without_upstream_credentials` 配置。

```moonbit
fn consume_order_key_pair(service : @authz.Service) -> @authz.Service raise @authz.CredentialHeaderError {
  service.with_consumed_credentials(["authorization", "api-key"])
}
```

运行 `moon run examples/server --target native -- paired-credentials`。订单示例要求 Bearer 令牌和 API 密钥都有效且对应同一用户。缺少任意一项或身份不一致返回 401，身份匹配后再检查订单权限。有效性、身份匹配和访问权限由策略判断。

## 用已验证的 JWT 限制租户访问

订单 API 可以交给 Envoy 验证 Bearer JWT，再交给 MoonBit 判断该主体能访问哪个租户。下面的策略只读取载荷中的 `sub` 和 `tenant`。调用方提供两个函数，按业务路由解析订单所属租户，并把主体映射为上游使用的账号。未识别的路径、主体或租户均返回 403。

```moonbit
fn jwt_order_service(
  tenant_for_path : (String) -> String?,
  account_for_subject : (String) -> String?,
) -> @authz.Service raise @authz.JwtConfigurationError {
  @authz.Service::with_jwt_claims(
    (req, _, claims) => {
      guard req.http_method == "GET" &&
        tenant_for_path(req.path) is Some(tenant) && tenant != "" &&
        claims.get("tenant") == Some(tenant) &&
        claims.get("sub") is Some(subject) && subject != "" &&
        account_for_subject(subject) is Some(account) && account != "" else { return Deny(403) }
      Allow([("x-authenticated-user", account)])
    },
    payload_key="orders",
    allowed_claims=["sub", "tenant"],
    allowed_headers=[],
    identity_headers=["x-authenticated-user"],
  ).without_upstream_authorization()
}
```

1. 在业务网关的 `http_filters` 中，将 JWT 配置片段放在 `envoy.filters.http.ext_authz` 前。把 `issuer`、`audiences` 和 `orders-jwks.json` 换成部署所用签发方、API 受众及可信公钥集。示例要求令牌携带过期时间，仅从 `Authorization: Bearer` 读取令牌。验签成功后，网关将载荷写入 `payload_in_metadata: orders` 并移除原始凭据。[JWT 过滤器配置片段](examples/jwt-claims/jwt-authn.yaml) · [Envoy JWT 过滤器字段](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/filters/http/jwt_authn/v3/config.proto)
2. 在 gRPC ext_authz 的 `typed_config` 中加入 `metadata_context_namespaces: [envoy.filters.http.jwt_authn]`。将 SDK 的 `payload_key` 与该提供方的 `payload_in_metadata` 设成同一个专用键。为其他签发方、JWT 头及验证错误使用不同的键。这个命名空间会随 Check 请求发往鉴权服务；`allowed_claims` 控制策略能读取其中哪些字段。鉴权服务的监听端应只允许可信网关连接。[Envoy 元数据转发设置](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto#L131-L147)
3. 运行 `moon run examples/server --target native -- jwt` 启动示例策略。主体为 `alice`、租户为 `acme` 的有效令牌可访问 `GET /tenants/acme/orders/1`。把路径换成其他租户会被拒绝。完整联调命令见「运行订单示例」，脚本会生成临时签名密钥、令牌和 JWKS。[订单策略](examples/server/policy.mbt)

`AsyncService::with_jwt_claims` 提供相同的选择规则。字段名按顶层键精确匹配，选定的空字符串会保留。缺失字段、数字、布尔值、数组及对象不会出现在字符串映射中。没有转发该命名空间或载荷键时，策略收到空映射。若选定路径包含重复字段，或网关为同一 JWT 命名空间发送了不支持的 `typed_filter_metadata`，SDK 在执行策略前返回 `InvalidRequest`。请求头、路由上下文及客户端证书主体仍可通过各自的参数读取。

### 从 JWT 角色数组授权

签发方可以用 `"roles": ["billing-viewer", "orders-reader"]` 表示一个用户拥有多个角色。用 `Service::with_jwt_fields` 或 `AsyncService::with_jwt_fields` 注册策略，将 `sub`、`tenant` 列在 `string_claims`，将 `roles` 列在 `string_list_claims`。策略的第三个参数是 `JwtFields`，可以按名称读取已选字段。各类型合计至少需要一个名称，每个名称只能出现一次。

```moonbit
fn has_order_reader(fields : @authz.JwtFields) -> Bool {
  fields.string_list_contains("roles", "orders-reader")
}
```

`string_list` 保留数组顺序和重复项。空数组返回 `Some([])`。字段缺失、值为单个字符串或数组中含有任何非字符串成员时，返回 `None`。策略可以精确匹配某一项。上例会拒绝 `"orders-reader"`、`["Orders-Reader"]` 和 `["orders-reader", 7]`。

沿用前面的 JWT 网关配置，运行 `moon run examples/server --target native -- roles`。读取 `GET /tenants/acme/orders/1` 需要已识别的主体、`tenant=acme` 和 `orders-reader` 角色。示例从验签后的载荷取这三个值，放行时给上游写入确认的用户身份并移除原始凭据。[启动配置](examples/server/main.mbt) · [订单策略](examples/server/policy.mbt)

### 用 JWT 布尔声明控制订单读取

如果签发方用 `"orders_enabled": true` 表示账户已开通订单读取权限，在 `with_jwt_fields` 中加入 `bool_claims=["orders_enabled"]`。同步和异步策略都可以通过 `JwtFields::boolean` 区分三个结果：`Some(true)`、`Some(false)` 和 `None`。字段缺失或 JSON 类型不符会返回 `None`，包括字符串 `"true"` 和数字 `1`。字段名按顶层键精确匹配。[Protobuf Value 类型](https://protobuf.dev/reference/protobuf/google.protobuf/#value)

```moonbit
fn orders_enabled(fields : @authz.JwtFields) -> Bool {
  fields.boolean("orders_enabled") == Some(true)
}
```

沿用 JWT 验签和元数据转发配置，运行 `moon run examples/server --target native -- order-access`。策略从已验签的令牌读取账户开关、主体和租户。开关为真且用户有权读取目标租户订单时，网关向上游传递已确认的身份并移除原始凭据。[订单服务](examples/server/main.mbt) · [JWT 过滤器配置](examples/jwt-claims/jwt-authn.yaml)

### 要求用户近期完成认证

订单 API 可以要求签发方在访问令牌中写入最近一次用户认证时间 `auth_time`。它以 Unix 秒表示，令牌刷新时的签发时间 `iat` 不能证明用户刚刚完成认证。[OpenID Connect 对 auth_time 的定义](https://openid.net/specs/openid-connect-core-1_0.html#IDToken)

同步和异步策略都可以在 `with_jwt_fields` 中配置 `number_claims=["auth_time"]`，再通过 `fields.number("auth_time")` 读取。缺失或类型不符返回 `None`。数值保留 Envoy 元数据的双精度浮点表示；需要逐位精确保留的长整数标识应由签发方作为字符串发送。

```moonbit
fn authenticated_within_five_minutes(fields : @authz.JwtFields, now_seconds : UInt64) -> Bool {
  fields.authenticated_within(now_seconds~, max_age_seconds=300UL)
}
```

传入服务端时钟的 Unix 整秒和允许的最大间隔。窗口包含两端，零秒窗口只接受当前秒。SDK 要求 Envoy 解码后的 `auth_time` 为 0 到 2⁵³−1 范围内的整数。缺失、类型错误、超出范围或晚于服务端时钟时返回 `false`。

使用订单 JWT 网关配置，运行 `moon run examples/server --target native -- recent-auth`。示例按服务端时钟的整秒比较，接受当前秒至 300 秒前（含边界）的认证时间；仍要求主体已识别，且请求路径与令牌租户一致。签发方需要在面向订单 API 的访问令牌中提供此声明。[订单策略](examples/server/main.mbt)

### 要求近期多因素认证

运行 `moon run examples/server --target native -- recent-mfa`，沿用订单 JWT 网关配置。示例要求受信任签发方在同一次用户认证的访问令牌声明中提供 `auth_time` 和 `amr`。策略要求认证发生在最近 300 秒内，并用 `fields.string_list_contains("amr", "mfa")` 检查签发方给出的多因素认证标记。主体与订单租户仍需匹配。[RFC 8176](https://www.rfc-editor.org/rfc/rfc8176.html#section-2)

将 `amr` 加入 `string_list_claims`，将 `auth_time` 加入 `number_claims`，即可在策略回调中使用下面的函数。数组查询区分大小写并匹配完整元素。声明缺失、类型错误或数组混有非字符串时，查询返回 `false`。接入前确认签发方会为符合要求的认证签发 `mfa` 标记。

```moonbit
fn has_recent_mfa(fields : @authz.JwtFields, now_seconds : UInt64) -> Bool {
  fields.authenticated_within(now_seconds~, max_age_seconds=300UL) &&
  fields.string_list_contains("amr", "mfa")
}
```

### 检查路由要求的 OAuth 权限

同一张令牌可以读取本租户订单，但未必能查看审计记录。示例中的详情路由要求 `orders:read`，审计路由要求同时具备 `orders:read` 和 `orders:audit`。网关通过路由上下文 `required_scopes` 指定要求，签发方通过 JWT 的字符串声明 `scope` 授予权限。示例策略先确认用户和租户，再比较这两个集合。[路由配置](examples/oauth-scopes/virtual-host.yaml) · [订单策略](examples/server/policy.mbt)

```moonbit
fn scopes_allow(granted : String, required : @authz.OAuthScopes) -> Bool {
  let scopes = @authz.OAuthScopes::parse(granted) catch { _ => return false }
  scopes.contains_all(required)
}
```

部署方可在装载静态权限配置时调用 `OAuthScopes::parse`，将结果复用于多个请求。单项检查用 `contains("orders:read")`。权限名区分大小写，多个权限用一个 ASCII 空格分隔。顺序和重复项不影响结果。`orders:read.all`、`orders:Read` 和 `orders:*` 均不授予 `orders:read`。空串、多余空格或非法字符会产生 `OAuthScopeError`。[RFC 6749 §3.3](https://datatracker.ietf.org/doc/html/rfc6749#section-3.3)

运行 `moon run examples/server --target native -- scopes`。沿用上一节的 JWT 过滤器及元数据转发设置，在业务网关的 `route_config.virtual_hosts` 中用随附虚拟主机替换原有的 `orders.example.test` 条目。对 `GET /tenants/acme/orders/1/audit`，持有正确租户和两项权限的用户获准；缺少任一权限返回 403。已授权租户的合法请求若携带语法有效的 scope，而路由缺少 `required_scopes` 或配置语法有误，示例报告服务故障，网关返回 503。

### 同一路由允许两种审计权限

如果内部审计员和外部审计员都可以查看订单审计记录，在审计路由的 `check_settings.context_extensions` 中配置：

```yaml
context_extensions:
  required_scopes: "orders:read"
  required_any_scopes: "orders:audit orders:external-audit"
```

令牌必须具备 `orders:read`，并且至少具备一项列出的审计权限。SDK 提供 `OAuthScopes::contains_any` 做区分大小写的完整权限名匹配。业务策略可与原有的 `contains_all` 组合使用。

```moonbit
fn can_audit(granted : @authz.OAuthScopes, mandatory : @authz.OAuthScopes, alternatives : @authz.OAuthScopes) -> Bool {
  granted.contains_all(mandatory) && granted.contains_any(alternatives)
}
```

`scopes` 和 `scope-array` 示例都支持这项配置。省略 `required_any_scopes` 时只检查必需权限；配置了该字段但列表为空或语法无效时，对已确认本租户身份且持有合法权限列表的请求返回 503。客户端缺少任一组所需权限时返回 403。[订单策略](examples/server/policy.mbt)

### 接入使用 `scp` 数组的签发方

部分签发方在访问令牌中用 `"scp": ["orders:read", "orders:audit"]` 表示权限。通过 `with_jwt_fields` 将 `scp` 加入 `string_list_claims`，再用 `OAuthScopes::from_tokens` 将数组转换为权限集合。下面的函数可用于同步和异步策略。[Okta 访问令牌中的 scp 示例](https://developer.okta.com/docs/concepts/oauth-claims/)

```moonbit
fn array_scopes_allow(fields : @authz.JwtFields, required : @authz.OAuthScopes) -> Bool {
  guard fields.string_list("scp") is Some(tokens) else { return false }
  let granted = @authz.OAuthScopes::from_tokens(tokens) catch { _ => return false }
  granted.contains_all(required)
}
```

每个数组元素必须是一个完整权限名，大小写敏感。重复权限会合并；空数组、空元素和含空格的元素都会使整组无效。若数组含非字符串成员，`string_list` 返回 `None`。

运行 `moon run examples/server --target native -- scope-array`，使用与 `scopes` 相同的 JWT 过滤器和路由配置。详情路由需要 `orders:read`；审计路由还需要 `orders:audit`。此模式的权限只取自已验签的 `scp` 数组，令牌中的 `scope` 字符串和请求头都不能补足缺失的权限。[路由配置](examples/oauth-scopes/virtual-host.yaml) · [订单策略](examples/server/policy.mbt)

## 查询外部权限服务

`AsyncService` 允许策略等待数据库或 HTTP 服务。下例将策略执行时限设为 350 ms，同一个服务器实例最多同时执行两个策略。在一个策略等待响应期间，其他 gRPC 流仍可完成鉴权。

```moonbit
async fn run_directory_service(policy : async (@authz.Request) -> @authz.Decision) -> Unit {
  let service = @authz.AsyncService::new(
    policy,
    allowed_headers=["authorization"],
    identity_headers=["x-authenticated-user"],
  )
  let server = @transport.new_async_server(service, policy_timeout_ms=350, max_in_flight=2)
  server.serve(host="127.0.0.1", port=19001)
}
```

默认限额为 250 ms 和每个服务器实例 64 个执行中的策略。并发名额用完时立即返回 gRPC `RESOURCE_EXHAUSTED`。策略执行超时返回 `DEADLINE_EXCEEDED`，依赖失败或显式返回 `Unavailable` 对应 `UNAVAILABLE`。示例网关将三者转成 HTTP 503，权限不足仍返回 403。直接调用 `AsyncService::check` 时，时限和并发预算由调用者管理。

异步策略中的网络 I/O 支持结构化取消。客户端断开或 RPC 到期会取消等待并释放名额。CPU 密集计算需要自行让出执行权。异步 Check 通过 moonrpc 的 `Pushed` 处理器分发，授权前置检查应写入策略回调，moonrpc 的同步 unary 拦截器不参与这条调用路径。[异步传输实现](transport/async_server.mbt)

下游模块若使用 `async test` 编写黑盒测试，在 `moon.mod` 中声明 `moonbitlang/async@0.22.5`，并在测试所在包的 `moon.pkg` 加入 `import { "moonbitlang/async" } for "test"`。这样本版工具链生成的 Native 测试入口能启动异步运行时。

### 多个异步监听器共用后端容量

如果两个监听器各允许 32 个并发检查，但它们访问的同一个权限后端最多适合承接 40 个检查，可创建一个 `PolicyCapacity::new(40)`，在创建两个服务时传入同一实例。以下函数可用于构建每个监听器。普通异步服务、带就绪探测的服务、可热更新服务、版本化服务及从检查点恢复的服务均支持 `shared_capacity`。

```moonbit
fn budgeted_order_server(
  service : @authz.AsyncService,
  budget : @transport.PolicyCapacity,
) -> @transport.ReloadableServer[@authz.AsyncService] raise @transport.AsyncServerConfigError {
  @transport.new_reloadable_async_server(service, max_in_flight=32, shared_capacity=budget)
}
```

就绪与消息数量检查先于容量判断。监听器先检查自己的 `max_in_flight`，再尝试占用共享名额。满载时立即返回 gRPC `RESOURCE_EXHAUSTED`；示例网关将其映射为 HTTP 503。策略结束、抛错、超时或客户端取消均会释放名额。不同进程各自持有预算，部署时应按所有副本的预算总和估算后端所需容量。

`budget.set_limit(n)` 即时调整上限。缩容会让已有检查继续完成，只有在途数量低于新上限时才会接收新检查。零可暂停接收，负数会返回配置错误。`budget.snapshot()` 提供当前上限、在途数、历史峰值以及因共享预算耗尽而拒绝的累计次数。监听器自身先行拒绝的请求不计入这个计数。

运行 `moon run examples/server --target native -- shared-capacity 19110 19111` 启动使用同一预算的两个监听器，另一进程可使用 19112 和 19113。每个监听器上限为 2，每个进程的预算为 3。完整联调脚本会启动测试权限目录、两个鉴权进程和真实 Envoy，分别通过定向入口和带 gRPC 健康检查的负载均衡入口发送订单请求。该场景使用回环端口 19100–19104 和 19110–19113。

在两个监听端口后加上第三个端口，例如 `shared-capacity 19110 19111 19120`，即可通过 `curl -fsS http://127.0.0.1:19120/metrics` 查看该进程的共享预算。

`PolicyCapacity::prometheus_text()` 导出五项指标，前缀为 `envoy_ext_authz_capacity_`。`limit` 是当前上限，`in_flight` 是已占用的名额，`in_flight_peak` 是该预算的历史峰值。`listener_rejected_total` 汇总使用同一预算的监听器因自身并发上限拒绝的请求，`rejected_total` 统计通过监听器检查后被共享预算拒绝的请求。两处同时满载时，只有前者加一。按副本抓取这两个计数器即可区分两类容量瓶颈，创建新预算时两项计数都从零开始。[双副本限流实测记录](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/listener-rejection-results.json)

在 Envoy 1.40.2 的双副本联调中，每个副本占满三个名额时各记录一次共享预算拒绝。请求完成后，占用量回到零，峰值保留为三；重启副本后，峰值和拒绝数都归零。[rc.34 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/capacity-metrics-results.json)

### 在线调整副本的并发上限

在 `supervised-capacity` 模式下，部署程序可以通过该进程的标准输入在线调整两个监听器共用的并发上限。每次写入一行，例如 `limit 1`，以换行结束。标准输出返回 `applied 1` 后新上限已经生效。若此时有两个策略正在执行，两者都可完成，后续检查要等到占用量低于 1 才能获准。`limit 0` 暂停接收，发出 `limit 3` 即可恢复。

命令值接受 0 至 2147483647 的十进制整数。带前导零、符号、额外空格或超出范围的值会收到 `rejected`，原上限继续生效。调整只影响当前进程，监听器自身的并发上限仍然有效。预算归零期间，健康检查仍报告原有就绪状态，需要把流量移走时应使用下线命令。[在线调整联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/live-capacity-results.json)

### 滚动下线时等待策略完成

部署程序可通过 `readiness.state()` 区分三个状态：新建或临时撤出服务时为 `NotReady`，允许接收鉴权检查时为 `Ready`，永久下线后为 `Retired`。就绪状态与并发预算独立。例如，上限降到零时，副本仍可报告 `Ready`，新检查会因为容量不足而被拒绝。

给 `shared-capacity` 或 `supervised-capacity` 指定指标端口后，抓取 `/metrics` 可同时读取容量和就绪状态。`envoy_ext_authz_readiness_state` 始终包含三个固定的 `state` 标签值：`not_ready`、`ready`、`retired`。当前状态的值为 1，另外两个为 0。下线期间，可以结合 `envoy_ext_authz_capacity_in_flight` 判断该副本是否仍有策略正在执行。自建指标端点可调用 `readiness.prometheus_text()` 导出同一组序列。[双副本联调记录](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/readiness-metrics-results.json)

`envoy_ext_authz_readiness_rejected_total` 统计实际到达鉴权服务、因就绪状态被拒绝的 `Authorization/Check` 调用。标签 `state="not_ready"` 表示临时撤出，`state="retired"` 表示永久下线。共用同一个 `Readiness` 的监听器合并计数，恢复接流后保留累计值。健康探测和因无健康端点而在 Envoy 直接返回的 503 均不会增加该计数。业务代码可用 `readiness.snapshot()` 同时读取状态和两项计数。[真实网关测试结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/readiness-rejection-results.json)

同一副本的异步监听器可以共用一个 `Readiness` 和一个 `PolicyCapacity`。下线时先调用 `readiness.retire()`，让这些监听器停止接收新检查，再调用 `budget.wait_idle()` 等待最后一个策略释放名额。预算已经空闲时立即返回。

如果部署程序有等待期限，可调用 `readiness.retire_and_wait(budget, timeout_ms=5000)`。返回 `true` 表示策略预算已清空，返回 `false` 表示等待超时。此时副本继续拒绝新检查，已有策略继续执行，部署程序可以再次等待。传入零即可立即查询。该接口跟踪共用预算的策略执行情况，连接排空仍由部署程序管理。

示例的标准输入命令 `retire 5000` 最多等待 5000 毫秒，返回 `policy-drained` 或 `policy-drain-timeout`。命令接受 0 至 2147483647 的规范十进制整数。格式错误时返回 `rejected` 并撤下就绪状态，此后可用 `ready` 恢复尚未永久下线的副本。[有期限的下线联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/bounded-drain-results.json)

```moonbit
pub async fn withdraw(
  readiness : @transport.Readiness,
  budget : @transport.PolicyCapacity,
) -> Unit {
  readiness.retire()
  budget.wait_idle()
}
```

运行 `moon run examples/server --target native -- supervised-capacity 19110 19111 19120`，在标准输入键入 `retire` 并回车。两个监听器共用的预算清空后，标准输出会写出 `policy-drained`。该信号表示策略执行完毕，gRPC 响应此时可能仍在传输。示例保留监听器和指标端点，部署程序可按自己的连接排空策略停止进程。标准输入提前关闭时，两个监听器也会永久退出接流。

双副本联调让两个监听器各持有一个阻塞请求，再下线该副本。Envoy 将新流量转给健康副本，原先的两个请求在策略恢复后均以 HTTP 200 到达上游。使用 `python3 verification/run.py --capacity-rounds 3` 可在构建示例后重复验证。[rc.35 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/policy-drain-results.json)

## 让 Envoy 路由指定权限

同一个授权服务可以保护多个路由。网关在 `check_settings.context_extensions` 中给路由配置资源和所需权限，策略根据已验证的用户身份检查这项权限。`Service::with_context` 和 `AsyncService::with_context` 都将 `allowed_context_keys` 选中的键作为第二个参数传给策略。键名区分大小写，`route.get(key)` 对缺失键返回 `None`，对显式配置的空串返回 `Some("")`。客户端同名请求头只能出现在 `req.headers` 中。已有的单参数策略可继续使用 `Service::new` 和 `AsyncService::new`。

```moonbit
async fn run_route_service(
  authenticate : (String) -> String?,
  permits : (String, String, String) -> Bool,
) -> Unit {
  let service = @authz.Service::with_context(
    (req, route) => {
      guard req.headers.get("authorization") is Some(credential) else { return Deny(401) }
      guard authenticate(credential) is Some(user) else { return Deny(401) }
      guard route.get("resource") is Some(resource) && resource != "" else { return Deny(403) }
      guard route.get("permission") is Some(permission) && permission != "" else { return Deny(403) }
      guard permits(user, resource, permission) else { return Deny(403) }
      Allow([("x-authenticated-user", user)])
    },
    allowed_context_keys=["resource", "permission"],
    allowed_headers=["authorization"],
    identity_headers=["x-authenticated-user"],
  )
  @transport.serve(service, host="127.0.0.1", port=19001)
}
```

示例虚拟主机 `orders.example.test` 配置 `resource=orders`、`permission=read`。`/orders/view` 继承这两项，`/orders/manage` 将 `permission` 覆盖为 `manage`。Alice 只有读取权限，Bob 同时拥有读取和管理权限。命中缺少配置的虚拟主机时，示例策略对已验证用户返回 403。鉴权服务的 gRPC 监听端应只接受可信网关的请求，因为路由上下文由该连接的调用方提供。[Envoy 配置语义](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/ext_authz/v3/ext_authz.proto#envoy-v3-api-field-extensions-filters-http-ext-authz-v3-checksettings-context-extensions) · [示例策略](examples/server/policy.mbt) · [路由验收结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/route-results.json)

## 按业务客户端证书授权

当工作负载使用证书调用订单网关时，业务网关负责验证客户端证书，MoonBit 策略根据网关报告的 `source.principal` 和路由权限决定是否放行。下例只允许订单读取服务发起 GET 请求。即使凭据有效，它访问管理路由也会收到 403。

```moonbit
fn orders_workload_service() -> @authz.Service raise @authz.RouteConfigurationError {
  @authz.Service::with_attributes(
    (req, attrs) => {
      guard req.http_method == "GET" &&
        attrs.source_principal == Some("spiffe://example.test/workload/orders-reader") &&
        attrs.route_context.get("resource") == Some("orders") &&
        attrs.route_context.get("permission") == Some("read") else { return Deny(403) }
      Allow([("x-authenticated-user", "orders-reader")])
    },
    allowed_headers=[],
    identity_headers=["x-authenticated-user"],
    allowed_context_keys=["resource", "permission"],
  )
}
```

`AsyncService::with_attributes` 支持相同的属性。`source_principal` 缺失或为空时返回 `None`。路由上下文只包含显式选择的键。Envoy 1.40.2 从直接连接它的对端证书中取第一个 URI SAN，缺少 URI 时依次取第一个 DNS SAN 和证书 Subject。这个字段只包含主体字符串。下方配置在 TLS 握手时额外要求客户端证书含指定命名空间的 URI SAN。无需设置 `include_peer_certificate`，SDK 也不会从客户端的 HTTP 头推导主体。[Envoy 1.40.2 主体提取实现](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/extensions/filters/common/ext_authz/check_request_utils.cc#L62-L92)

在订单网关的 `orders_gateway` 监听器中，将 TLS 配置片段作为 `filter_chains[0].transport_socket` 的值。准备与 `orders.example.test` 匹配的服务端证书链 `orders-gateway-chain.pem`、私钥 `orders-gateway-key.pem` 和签发客户端证书的 `workload-ca.pem`，从存放这三个文件的目录启动 Envoy。在 SDK 端运行 `moon run examples/server --target native -- principal`。获准的客户端向虚拟主机 `orders.example.test` 发起 `GET /orders/view` 时，网关将 `x-authenticated-user: orders-reader` 写入上游请求。完整联调脚本会临时生成这些凭据并启动测试上游。[订单网关](verification/envoy.yaml) · [客户端 TLS 配置片段](examples/client-principal/downstream-tls.yaml) · [可运行策略](examples/server/policy.mbt)

该属性由发送 Check 请求的网关填写。请将 SDK 监听端限制为可信网关可达，跨主机连接可使用下节的双向 TLS。若还有一层代理在业务网关之前终止客户端 TLS，业务网关看到的主体属于与它直接建立 TLS 连接的对端。[Envoy v3 属性定义](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/service/auth/v3/attribute_context.proto)

## 验证网关与鉴权服务的连接

Envoy 和鉴权服务跨主机部署时，可以在 gRPC 连接上使用双向 TLS。`mutual_tls` 接收三个 PEM 字节串，依次是鉴权服务证书链（叶证书在前）、匹配的未加密私钥和用于验证网关客户端证书的 CA 集合。它使用 TLS 1.3 和 HTTP/2，每条新连接均要求客户端出示证书。同步、异步和带就绪探测的服务器都可在首次 `serve` 时传入此配置。如果先调用 `bind`，要在 `bind` 时传入 `tls`，后续 `serve()` 会复用已绑定的监听器。

```moonbit
async fn run_authenticated_listener(
  service : @authz.Service, host : String, chain : Bytes, key : Bytes, gateway_ca : Bytes,
) -> Unit {
  let tls = @transport.mutual_tls(chain, key, gateway_ca)
  @transport.new_server(service).serve(host~, port=19001, tls~)
}
```

在 Envoy 的 `authz` 集群保留 HTTP/2 配置，并加入以下 `transport_socket`。示例使用独立的服务端与客户端信任根。`authz.example.test` 需与鉴权服务证书中的 DNS SAN 一致。配置中的文件名应指向部署时提供的 PEM 文件。[Envoy 证书验证配置](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto)

```yaml
transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
    sni: authz.example.test
    common_tls_context:
      alpn_protocols: [h2]
      tls_params:
        tls_minimum_protocol_version: TLSv1_3
        tls_maximum_protocol_version: TLSv1_3
        ecdh_curves: [P-256]
      tls_certificates:
        - certificate_chain: { filename: gateway-chain.pem }
          private_key: { filename: gateway-key.pem }
      validation_context:
        trusted_ca: { filename: authz-ca.pem }
        match_typed_subject_alt_names:
          - san_type: DNS
            matcher: { exact: authz.example.test }
```

鉴权服务按指定 CA 验证网关的证书链。请用专用 CA 为获准网关签发带 `clientAuth` 和 `digitalSignature` 的证书。SDK 信任该 CA 下符合客户端认证用途的证书，按单个客户端 SAN 限制身份和检查吊销状态需由部署层提供。HTTP 用户身份仍由授权策略验证。当前 moonrpc 在接受下一条连接前完成本次 TLS 握手，未完成的握手会延迟新连接。部署时可限制访问该端口的来源，并复用 HTTP/2 长连接。[mTLS 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/mtls-results.json)

持有部署凭据时，可用 `moon run examples/server --target native -- mtls authz-chain.pem authz-key.pem gateway-ca.pem` 启动回环示例。文件分别对应服务端证书链、服务端私钥和网关客户端 CA。

### 只允许指定网关连接

多个网关共用一个 CA 时，可在鉴权服务旁运行第二个 Envoy。业务网关通过 TLS 1.3 和 HTTP/2 连接这个入口。入口要求客户端证书链通过验证、至少一个 URI SAN 精确等于配置值，并根据 CA 签发的吊销清单（CRL）检查叶证书。身份取自 TLS 握手。通过握手后，每个订单请求仍需通过 MoonBit 的用户认证与权限检查。[服务侧 Envoy 配置](examples/gateway-identity/envoy.yaml) · [Envoy 证书验证字段](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto)

1. 让 MoonBit 服务在同一网络命名空间的 `127.0.0.1:19001` 监听明文 HTTP/2。可从源码目录运行 `moon run examples/server --target native -- readiness`，在标准输入写入一行 `ready` 启用订单策略。限制对这个回环端口的直接访问，同一命名空间中的进程能绕过入口连接它。
2. 将服务侧配置保存为 `envoy.yaml`，在同一工作目录提供服务端证书链 `authz-chain.pem`、私钥 `authz-key.pem`、网关信任根 `gateway-ca.pem` 和网关叶证书签发方的有效 CRL `gateway-crl.pem`。将配置中的 `spiffe://example.test/gateway/orders` 替换为获准网关证书的 URI。在此目录运行 `envoy --mode validate -c envoy.yaml`，再运行 `envoy --disable-hot-restart -c envoy.yaml`。在同一主机上为两个 Envoy 启用热重启时，分别指定不同的 `--base-id`。
3. 将业务网关的 `authz` 集群指向服务侧 Envoy 的地址和端口，使用上一节的客户端 TLS 配置，并保持 `failure_mode_allow: false`。示例入口监听 `127.0.0.1:19005`。跨主机部署时，将这个入口绑定到业务网关可达的受限地址，MoonBit 端口仍绑定回环。入口只转发 POST 调用的 `Authorization/Check`、`Health/Check` 和 `Health/Watch`。

证书续签可以保留同一 URI。在 CRL 的 `nextUpdate` 前部署新清单，并重启或滚动替换服务侧 Envoy 以加载它。发生吊销时立即执行这项更新，新握手将拒绝已列入清单的序列号。需要立即撤销访问时，还要关闭使用旧验证配置建立的 HTTP/2 长连接。[网关身份联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/gateway-identity-results.json)

## 在策略就绪后接收流量

策略依赖密钥或权限快照时，可以先启动监听，让网关探测服务。为每个需要独立切换的实例创建 `@transport.Readiness::new()`，再用 `readiness.new_server(service)` 或 `readiness.new_async_server(service)` 创建服务器。初始状态是 `NOT_SERVING`。应用成功装载策略后调用 `readiness.set_ready(true)`，网关即可通过标准 gRPC 健康检查发现该实例。探测支持 `Health/Check` 与 `Health/Watch`，服务名可填写 `envoy.service.auth.v3.Authorization` 或空字符串。[gRPC 健康检查](https://grpc.io/docs/guides/health-checking/)

临时暂停接流时调用 `readiness.set_ready(false)`，恢复时调用 `set_ready(true)`。滚动发布中，实例确定要退出时调用 `readiness.retire()`。共用这个句柄的监听器会持续报告 `NOT_SERVING`，后续就绪回调和重复摘流都不会重新开放鉴权。其他副本可用各自的句柄独立接流。

摘流在 SDK 端立即生效：新鉴权调用返回 gRPC `UNAVAILABLE`，已开始的异步策略仍可在原有时限内完成。应用可以继续接受健康探测，等网关切走流量后再调用 `server.graceful_stop()` 关闭监听。直接调用 `Service::check` 或 `AsyncService::check` 的程序自行管理就绪状态。

在 Envoy 的 `authz` 集群中加入以下字段，并保留 ext_authz 过滤器的 `failure_mode_allow: false`。单实例部署将 `healthy_panic_threshold` 设为零后，网关在所有实例都不健康时返回配置的错误响应。以下是接入示例，联调脚本将间隔缩短到 200 ms 以验证切换。[Envoy 健康检查配置](https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/core/v3/health_check.proto) · [联调脚本](verification/run.py)

```yaml
health_checks:
  - timeout: 1s
    interval: 2s
    no_traffic_interval: 2s
    healthy_threshold: 1
    unhealthy_threshold: 1
    grpc_health_check:
      service_name: envoy.service.auth.v3.Authorization
common_lb_config:
  healthy_panic_threshold: { value: 0 }
  update_merge_window: 0s
```

示例关闭了健康状态更新的合并窗口，使 Envoy 将探测结果及时传给负责选取实例的工作线程。使用默认的 1 秒合并窗口时，验收中曾出现管理接口已显示实例退出、工作线程仍向该实例发起鉴权的情况。在下一次探测和状态传播完成前，刚停止接流的 SDK 会对这些请求返回 `UNAVAILABLE`。[Envoy 集群更新配置](https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/cluster/v3/cluster.proto#envoy-v3-api-field-config-cluster-v3-cluster-commonlbconfig-update-merge-window)

## 在线更新授权策略

在监听器运行期间，可以用一份完整的新 `Service` 替换当前策略。下例接入应用已有的配置订阅函数。`subscribe` 注册回调后返回，订阅方在读完并验证整份配置、成功构造服务后调用回调。解析或构造失败时，继续使用上一次成功安装的服务。

```moonbit
async fn serve_order_policies(
  initial : @authz.Service,
  subscribe : ((@authz.Service) -> Unit) -> Unit,
) -> Unit {
  let live = @transport.new_reloadable_server(initial)
  subscribe(next => live.replace_service(next))
  live.server.serve(host="127.0.0.1", port=19001)
}
```

异步策略使用 `new_reloadable_async_server`。每个请求通过准入检查时读取一次当前服务。替换后，后续请求使用新策略和新身份头配置。默认情况下，正在等待权限查询的请求仍按原服务生成响应。每一版的 `identity_headers` 都应包含上游信任的全部身份头，以便 SDK 在放行时覆盖或删除这些头。需要隔离两个版本的业务数据时，让每个回调持有独立的只读快照。[传输接口](transport/pkg.generated.mbti)

超时、并发名额及可选的 `readiness` 属于服务器，多次替换共用这些设置。多副本部署需要向每个实例分发更新。

运行 `moon run examples/server --target native -- reload`。示例启动时拒绝所有订单读取。在该进程的标准输入中逐行输入以下内容，每行是一份完整的权限表。

```text
acme=alice,other=bob
other=bob
empty
```

第一行让 Alice 读取 Acme 的订单，让 Bob 读取 Other 的订单。第二行撤销 Alice 的权限，第三行撤销全部权限。服务在更新完成后输出 `applied`。重复租户、未知用户、语法错误或超过 1024 字节的配置行会收到 `rejected`，服务继续使用原表。行以 LF 或 CRLF 结束，关闭标准输入会停止示例。配置输入由本机监督进程持有。[订单示例](examples/server/reload.mbt)

### 撤权时丢弃尚未发出的异步结果

Alice 发起订单查询后，鉴权服务正在等待权限目录回复。此时管理员撤销了 Alice 的权限。若要求这次查询也不能使用旧授权，可在 `new_reloadable_async_server`、`new_versioned_async_server` 或 `with_checkpoint_async_server` 中设置 `reject_stale_results=true`。

```moonbit
let live = @transport.new_versioned_async_server(
  policy,
  revision=1UL,
  reject_stale_results=true,
)
```

SDK 在异步检查完成后、将响应交给 gRPC 发送前再次检查服务状态。等待期间只要发生过策略替换或从就绪转为未就绪，旧的放行和拒绝结果都会被丢弃，调用方收到 `UNAVAILABLE`。即使副本随后恢复就绪，也不会重新使用旧结果。联调网关将这类错误映射为 HTTP 503。该选项不会自动重试策略、取消正在执行的查询或撤回已经发出的响应。

按版本发布时，安装更高版本即使内容相同也会使旧结果失效。重复版本、旧版本、写入失败和未改变就绪状态的目标更新不会使结果失效。策略超时和后端故障保留原有错误。

`live.discarded_results()` 返回当前监听器丢弃的结果总数，未启用时返回 `None`。策略层的 `CheckMetrics` 记录策略生成的结果，排查上游实际收到的请求时还需核对丢弃计数。示例 `reload-checkpoint-async` 使用与 `reload-checkpoint` 相同的参数，先检查本地权限表，再查询回环端口 19003 的权限目录。示例默认开启保护，并在查询端口的 `/metrics` 提供 `envoy_ext_authz_discarded_results_total`。

运行下文的 `--rollout-rounds 5` 会额外启动异步服务和测试目录。脚本在目录收到请求后暂停回复，确认更新回执后再放行回复。5 轮共验证 50 次异步请求，其中 15 个旧放行结果和 5 个旧拒绝结果被丢弃。这 20 次请求均返回 503，上游收到 0 次请求。[异步测试](transport/async_result_guard_wbtest.mbt) · [五轮实测](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/async-result-guard-rounds.json) · [完整联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/async-result-guard-results.json)

### 撤权后取消仍在等待的权限查询

当权限目录响应较慢时，即使 SDK 最终会丢弃旧结果，请求也可能占用最后一个并发名额。在 `new_reloadable_async_server`、`new_versioned_async_server` 或 `with_checkpoint_async_server` 中设置 `cancel_stale_checks=true`，策略替换或服务从就绪转为未就绪时，SDK 会请求取消仍在执行的旧检查。此选项默认关闭，开启时同时启用发送前的结果检查。

| 等待期间发生的事件 | 启用取消后的处理 |
|---|---|
| 安装新策略，或手动、自动停止接流 | 取消旧检查并返回 gRPC `UNAVAILABLE`。立即恢复就绪也不会恢复旧检查。 |
| 重复发布、低版本更新、检查点写入失败、重复确认就绪 | 继续等待原策略。 |
| 策略超时或调用方断开 | 按原有超时和连接取消逻辑处理，不增加撤权取消计数。 |

取消依赖回调响应异步取消信号。同步计算或受 `protect_from_cancel` 保护的操作可能延迟退出。SDK 等回调清理完成后才释放监听器和共享预算中的名额。远端目录可能继续处理已经发出的查询。该机制无法撤回已发送的鉴权响应。

调用 `live.cancelled_stale_checks()` 获取本监听器因策略替换或停止接流而取消的检查总数，手动和自动取消均可统计。两种模式都未开启时返回 `None`。示例通过 `envoy_ext_authz_cancelled_stale_checks_total` 导出此值。若策略先完成，发送前检查发现结果已失效，只有 `discarded_results()` 增加。

异步示例在目录参数后接受 `[--cancel-stale-checks | --manual-stale-cancellation] [--max-in-flight 上限]`，再接查询端口和其他检查点参数。上限默认为 64。以下命令使用已初始化的检查点目录，权限目录监听回环端口 19003。

```sh
moon run examples/server --target native -- reload-checkpoint-async order-checkpoint --cancel-stale-checks --max-in-flight 1 19006 --ready-at-revision 1
```

使用 `python3 verification/run.py --rollout-rounds 5 --output checkpoint-rollout.json` 可自动启动所需服务。取消测试将并发上限设为 1，在 Alice 等待目录回复时请求 Bob 的订单，确认名额已满。随后安装撤权策略，或先停止接流再恢复。5 轮共 45 次请求，10 次旧检查均返回 503，上游收到 0 次。目录仍未回复 Alice 时，Bob 的 10 次重试均返回 200，上游读到的身份均为 Bob。[原生边界测试](transport/stale_cancellation_wbtest.mbt) · [五轮数据](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/stale-cancellation-rounds.json) · [完整联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/stale-cancellation-results.json)

### 发布后等待旧策略退出

发布新的权限表后，部署程序可能需要关闭旧策略专用的连接池。若新策略仍在接收流量，共享并发预算可能一直有请求。此时可以在替换成功后调用 `live.stale_checks()`，只等待调用时已经失效、仍在执行或清理的检查。

```moonbit
if live.stale_checks() is Some(checks) {
  if checks.wait(timeout_ms=1000) {
    println("stale checks drained")
  } else {
    println(checks.pending())
  }
}
```

- `new_reloadable_async_server`、`new_versioned_async_server` 和 `with_checkpoint_async_server` 启用 `reject_stale_results`、`cancel_stale_checks` 或 `manual_stale_cancellation` 后支持此接口。同步服务或未启用保护的服务返回 `None`，无法据此判断是否已清理完毕。
- `pending()` 返回这批检查中尚未退出的数量。等待范围包括此前多次替换或停止接流造成的失效检查。后续发布和新请求不会扩大范围。要确认下一次发布的清理进度，需重新调用 `stale_checks()`。
- `wait` 的超时适用于整批检查。非正数立即查询，超时返回 `false`。超时或取消等待不会中止策略执行，可以用原句柄重试。多个等待者可以共享同一句柄。

确认范围限于当前监听器的本地策略回调及其清理工作。若多个监听器共用旧资源，需在各自完成策略切换后分别等待。远端权限目录和 gRPC 响应传输可能仍在继续。

在 `reload-checkpoint-async` 的标准输入中发送 `wait-stale 0` 立即查询，或发送 `wait-stale 1000` 最多等待一秒。返回 `stale-pending` 或 `stale-drained`，后面的数字是已安装版本。同步示例返回 `stale-disabled`。控制命令串行执行，等待期间仍可处理鉴权请求。通过 `/metrics` 的 `envoy_ext_authz_stale_checks_pending` 可以查看采集时所有尚未退出的旧检查。

运行 `--rollout-rounds 5` 时，脚本让 Alice 的第 7 版查询停在权限目录，确认 15 毫秒等待超时后依次发布第 8、9 版。5 轮中待清理数都保持为 1，Bob 均能按第 9 版读取订单。目录恢复后待清理数归零，Alice 的旧请求返回 503，重新请求返回 403，两次请求均未到达上游。[多版本和并发等待测试](transport/stale_checks_wbtest.mbt) · [五轮实测](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/stale-check-drain-rounds.json) · [完整联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/stale-check-drain-results.json)

### 宽限期过后只取消快照里的旧检查

如果多数检查能在几十毫秒内自行退出，偶尔才遇到慢查询，可以给旧检查留一段清理时间。创建异步服务时设置 `manual_stale_cancellation=true`，SDK 会丢弃已失效的结果，等调用方发出取消请求。手动模式默认关闭，与 `cancel_stale_checks=true` 同时使用会触发 `ConflictingStaleCancellationModes`。

```moonbit
if live.stale_checks() is Some(checks) {
  if !checks.wait(timeout_ms=50) {
    if checks.request_cancel() is Some(count) {
      println(count)
    }
    if !checks.wait(timeout_ms=1000) {
      println(checks.pending())
    }
  }
}
```

`request_cancel()` 返回本次新发出取消信号的检查数。重复调用或使用重叠快照时，同一批检查只计一次。空快照返回 `Some(0)`，未开启手动模式返回 `None`。等待期间发生的后续撤权不会扩大原快照的范围。受保护的回调可能仍在执行，确认 `wait` 返回 `true` 后才能释放这批回调专用的资源。

示例服务使用 `--manual-stale-cancellation` 启动。假设已安装第 2 版策略，部署程序可以依次向标准输入写入以下命令。

| 命令 | 预期回复 | 含义 |
|---|---|---|
| `wait-stale 50` | `stale-pending 2` | 50 毫秒后仍有旧检查。若已返回 `stale-drained 2`，可跳过后续命令。 |
| `cancel-stale 2` | `cancel-requested 2` | 当前版本匹配，已发出取消信号。没有需要新取消的检查时返回 `no-cancel 2`。 |
| `wait-stale 1000` | `stale-drained 2` | 已确认本地清理结束。仍返回 `stale-pending` 时需继续等待。 |

每条命令各自获取快照。版本不匹配时，`cancel-stale` 返回 `base-mismatch` 和当前版本。版本匹配但未开启手动模式时返回 `stale-disabled`。同一版本内也可能发生就绪状态变化，若须精确限定在最初等待的那批检查，请保留 SDK 句柄或使用下文的 `drain-stale` 命令。

真实 Envoy 联调将并发上限设为 1，每轮分别测试策略替换和停止接流。5 轮中，10 次等待均在 15 毫秒后返回仍有旧检查，错误版本的命令均未中止查询。手动取消后，Alice 的 10 次旧请求均返回 503，均未到达上游。权限目录仍未回复 Alice 时，Bob 的 10 次重试均返回 200。[快照与监听器隔离测试](transport/manual_cancellation_wbtest.mbt) · [五轮实测](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/manual-stale-cancellation-rounds.json) · [完整联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/manual-stale-cancellation-results.json)

### 用同一份快照等待、取消并确认清理

如果部署程序分三次获取快照，等待期间新失效的请求也可能被取消。启用 `manual_stale_cancellation=true` 后，可以用 `drain` 在一份快照上完成三个步骤。下面的调用先给旧检查 50 毫秒自行结束，再向仍在执行的检查请求取消，最后最多等 1000 毫秒确认本地清理。

```moonbit
if live.stale_checks() is Some(checks) {
  if checks.drain(grace_ms=50, cleanup_ms=1000) is Some(report) {
    println(report.signalled)
    if report.remaining > 0 {
      println(checks.wait(timeout_ms=1000))
    }
  }
}
```

- `initial` 是调用开始时快照中仍未退出的检查数。`signalled` 是本次新发出取消信号的检查数，已收到信号的检查不会重复计数。实际取消数由 `cancelled_stale_checks()` 统计。
- `remaining` 是返回时仍未完成本地清理的检查数。只有它为 0，才能确认这份快照已清空。若仍有任务在清理，可保留原句柄再次调用 `wait`。
- 两段时间分别计算，每段由整批检查共用。SDK 把非正值视为立即查询。宽限期内取消等待不会发出信号，清理阶段取消等待也无法撤回已发出的信号。未开启手动模式时，`drain` 立即返回 `None`。

在 `reload-checkpoint-async` 示例的标准输入中写入 `drain-stale 3 50 1000`。三个参数依次是期望的已安装版本、宽限期毫秒数和清理等待毫秒数。版本必须是规范的无符号十进制数，两段时间均须在 0 到 2147483647 之间。控制命令串行执行，等待期间鉴权服务仍可接收请求。

| 回复示例 | 部署程序如何处理 |
|---|---|
| `drain-complete 2 2 0 3` | 版本 3 下，开始时有 2 个旧检查，本次向 2 个发出信号，剩余 0 个。 |
| `drain-pending 1 1 1 3` | 仍有 1 个检查未退出。继续保留资源，可用 `wait-stale` 确认当前所有旧检查的状态。 |
| `base-mismatch 4` | 已安装版本为 4，本次没有发出信号。重新核对发布目标。 |
| `stale-disabled 3` 或 `rejected 3` | 分别检查手动取消开关和命令参数。 |

在 Envoy 1.40.2 上将并发上限设为 2，让第 1、2 版各有一个查询停在权限目录。安装第 3 版后，错误版本的清理命令未释放任何名额。5 轮中，正确命令均返回 `drain-complete 2 2 0 3`，10 次旧请求均返回 503，均未到达订单服务。两次目录查询仍未回复时，Bob 每轮都能使用新策略读取订单。[原生边界测试](transport/stale_drain_wbtest.mbt) · [五轮实测](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/stale-drain-grace-rounds.json) · [完整联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/stale-drain-grace-results.json)

### 在后台清理旧检查，同时接收紧急撤权

如果下一次撤权不能等到宽限期结束，启用 `manual_stale_cancellation=true` 后可用 `start_drain` 提交后台任务。快照范围和初始数量在提交时确定，宽限期从子任务运行时开始。下面的例子在等待旧检查退出时先撤下监听器。此次停止接流新产生的失效检查留给下一次清理。

```moonbit
@async.with_task_group(group => {
  if live.stale_checks() is Some(checks) &&
    checks.start_drain(group, grace_ms=500, cleanup_ms=1000) is Some(task) {
    readiness.set_ready(false)
    let report = task.wait()
    println(report.remaining)
  }
})
```

这里的 `readiness` 是创建监听器时传入的就绪开关。未启用手动模式时，`start_drain` 返回 `None`。调用方可用 `task.try_wait()` 查询进度，任务仍在运行时返回 `None`。退出任务组会取消尚未完成的后台任务。显式调用 `task.cancel()` 也可停止等待，已发出的取消信号仍然有效。

在 `reload-checkpoint-async` 示例中启用 `--manual-stale-cancellation`，通过标准输入提交命令。每条回复的最后一个数都是回复时已安装的策略版本。下表从第 2 版开始，假设已有一个旧查询正在等待目录回复。

| 命令 | 可能的回复 | 含义 |
|---|---|---|
| `start-drain 2 500 1000` | `drain-started 1 2` | 核对版本后启动任务 1。两段等待时间与 `drain-stale` 相同。 |
| `start-drain 2 0 0` | `drain-busy 1 2` | 任务 1 尚在运行，重复提交不会替换它。 |
| `ready-at 3` | `waiting 2` | 立即停止接流，等待第 3 版。 |
| `poll-drain 1` | `drain-running 1 2` | 任务 1 仍在运行。 |
| `poll-drain 1` | `drain-finished 1 1 1 0 2` | 数字依次为任务号、初始数、新发信号数、返回时剩余数和当前版本。 |

`stop-drain 1` 停止运行中的任务并返回 `drain-stopped 1 2`。若任务已经结束，查询和停止都会返回原报告。报告记录完成时的状态，剩余数大于 0 时可用 `wait-stale` 重新确认当前全部旧检查的清理进度。示例只保留最近一次后台任务的操作句柄。停止后或启动新任务后，可用 `report-drain` 读取归档结果。编号只在本次进程内有效，重启后须丢弃旧编号。

[五轮 Envoy 联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/background-drain-rounds.json)中，每轮在宽限期内停止接流，再安装下一版策略。两个版本的旧查询同时占用并发名额时，第一份快照只取消其中一个。另一条查询仍在等待时，Bob 的 5 次订单请求均返回 200，上游仅收到核实后的身份。两条旧查询每轮均返回 503，均未到达上游。[原生边界测试](transport/background_drain_wbtest.mbt) · [完整联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/background-drain-results.json)

### 确认一批旧检查是否已退出

连续发布策略时，第一批检查可能已经结束，第二批仍在等待。保留第一次调用 `live.stale_checks()` 得到的句柄，用 `checks.progress()` 查询这批检查的当前状态。查询不会发送取消信号，也不会等待清理。

| 字段 | 含义 |
|---|---|
| `captured` | 获取快照时的检查数，之后保持不变。如果稍后才启动清理任务，任务报告中的 `initial` 可能更小。 |
| `pending` | 这批检查中仍在执行或清理的数量。降至 0 表示本地回调已全部退出，远端查询仍可能继续。 |
| `cancel_requested` | 在 `pending` 中已请求手动取消的数量，包含从重叠快照发出的请求。未启用手动模式时为 `None`。 |

示例服务保留最近一个后台任务的快照。下面假设任务 1 在第 2 版启动，随后安装第 3 版。此时有两个失效检查，只有第一个属于任务 1。

| 标准输入命令 | 回复示例 | 含义 |
|---|---|---|
| `progress-drain 1` | `drain-progress 1 2 1 1 0 3` | 数字依次为任务号、启动时安装的版本、捕获数、未退出数、其中已请求取消的数量和当前版本。 |
| `signal-drain 1 2` | `base-mismatch 3` | 期望版本与当前版本不一致，未发出信号。 |
| `signal-drain 1 3` | `drain-signalled 1 1 3` | 向任务 1 的快照提前发出取消请求，新增 1 个。重复执行时新增数为 0。 |
| `progress-drain 1` | `drain-progress 1 2 1 0 0 3` | 任务 1 的检查已退出。后续失效的检查不影响这个结果。 |

`signal-drain` 核对任务号和当前版本，沿用原快照，不会停止后台任务或重置计时。手动提前发出的信号单独计数，任务不再重复发送。`poll-drain` 保留任务返回时的报告，即使报告里的剩余数大于 0，稍后也可用 `progress-drain` 确认同一批检查是否已退出。任务停止或被新任务替换后，`poll-drain`、`progress-drain`、`stop-drain` 和 `signal-drain` 对旧编号返回 `drain-unknown`。

手动模式下，`/metrics` 额外提供 `envoy_ext_authz_stale_checks_cancel_requested`，统计监听器上已请求取消但尚未退出的旧检查。它是 `envoy_ext_authz_stale_checks_pending` 的子集，两个指标都覆盖当前监听器的所有旧检查。

[五轮 Envoy 联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/scoped-drain-progress-rounds.json)中，两个并发名额均被占用。每轮提前取消第一批后，第二批仍在等待，Bob 均能使用释放的名额读取订单。两个旧请求每轮均返回 503，均未到达上游。[进度与重叠快照测试](transport/stale_progress_wbtest.mbt) · [完整联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/scoped-drain-progress-results.json)

### 跨版本查询后台清理结果

若部署程序在第 4 版启动清理，直到第 5 版发布后才来读取结果，可用 `report-drain 3` 查询任务 3。示例服务保留当前任务和最近 32 条归档记录。主动停止时立即归档，正常结束的任务在下一次成功启动时归档。启动失败不会挤掉已有记录。

| 回复示例 | 如何解读 |
|---|---|
| `drain-running 3 4` | 任务 3 仍在运行，当前版本为 4。 |
| `drain-report 3 4 1 1 1 5` | 任务 3 在第 4 版启动，初始 1 个检查，新发 1 个取消信号，任务返回时仍有 1 个检查未退出。查询时已安装第 5 版。 |
| `drain-interrupted 1 2 1 1 0 5` | 任务 1 在第 2 版启动。快照捕获 1 个检查，停止等待时仍有 1 个未退出，其中 0 个已请求取消。查询时已安装第 5 版。 |
| `drain-unknown 1 5` | 当前进程没有保留这个编号的记录，不能据此推断清理已完成。 |

归档只保留任务编号、启动版本、结束方式和计数。历史计数不会随后续清理变化。若要在下次发布后确认原快照的本地回调是否全部退出，请保留 SDK 的 `StaleChecks` 句柄并调用 `progress()` 或 `wait`。示例进程重启后历史清空，任务编号从 1 重新开始。

自行实现控制通道时，每个串行任务队列可单独创建一份 `@transport.StaleDrainHistory`。容量可设为 1 至 4096，默认 32，超出范围时构造函数返回 `None`。按递增的非零编号写入 `Finished(report)` 或 `Stopped(progress)`。重复或倒序写入返回 `false`，已有记录保持不变。

```moonbit
let history = @transport.StaleDrainHistory::new(limit=32).unwrap()
if history.record(id, revision=start_revision, Finished(report)) {
  println(history.recent().length())
}
```

`get(id)` 按编号查找记录，`recent()` 返回从新到旧排列的数组副本。容量满时，下一条有效写入只淘汰最早的一条。[容量与编号边界测试](transport/drain_history_wbtest.mbt) · [五轮发布回归](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/drain-history-rounds.json) · [完整 Envoy 联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/drain-history-results.json)

### 防止迟到的更新恢复已撤销的权限

若配置订阅会重试或乱序投递，用 `new_versioned_server(initial, revision=...)` 或 `new_versioned_async_server` 启动服务。由可信配置源为每份完整策略分配严格递增的 `UInt64` 版本号。订阅方准备好策略后调用 `replace_if_newer`，通过 `current_revision()` 查询当前版本。

```moonbit
fn install_order_snapshot(
  live : @transport.VersionedServer[@authz.Service],
  revision : UInt64,
  data : Bytes,
  build : (Bytes) -> @authz.Service raise,
) -> @transport.PolicyUpdate raise {
  let next = build(data)
  live.replace_if_newer(next, revision~)
}
```

| 提交版本 | 返回值 | 对当前策略的影响 |
|---|---|---|
| 高于当前版本 | `Applied` | 安装新策略并更新版本号，后续请求立即使用新策略。 |
| 等于当前版本 | `AlreadyCurrent` | 保留首次安装的内容。同版本的内容即使不同也会被忽略。 |
| 低于当前版本 | `Stale` | 保留当前策略和版本号。 |

运行 `moon run examples/server --target native -- reload-versioned`，依次在标准输入中提交以下三行。版本 10 授予 Alice 权限，版本 12 撤销权限。迟到的版本 11 会收到 `stale 12`，Alice 再次读取同一订单仍会收到 403。

```text
10 acme=alice
12 empty
11 acme=alice
```

示例要求版本号使用无前导零的十进制写法，版本号、分隔空格和权限表合计最多 1024 字节。无效配置会返回 `rejected` 和当前版本号，修正后可以重试同一候选版本。需要恢复历史策略时，用更高版本号重新发布那份内容。版本顺序在单个运行中的服务器实例内生效。重启后若要继续拦截旧消息，部署方需同时恢复已保存的策略及其对应版本号，再接收订阅更新。示例每次从版本 0 和空权限表启动。[版本化订单示例](examples/server/versioned.mbt)

部署程序可以单独查询每个副本已生效的版本。启动时在 `reload-versioned` 或 `reload-checkpoint <directory>` 后加上一个查询端口，例如 `moon run examples/server --target native -- reload-versioned 19006`。保持标准输入打开，在另一个终端执行 `curl -fsS http://127.0.0.1:19006/revision`。对上面的三次更新，最终读数应为 `12`。

查询端口绑定在回环地址，每次 GET 从运行中的策略读取版本号，响应为十进制文本并带有 `Cache-Control: no-store`。核对目标版本时可去掉末尾换行并比较文本。判断版本先后时应按无符号 64 位整数比较。检查点模式在恢复策略后才开放查询。[版本查询联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/policy-revision-results.json)

### 进程重启后恢复已生效的策略

发布回执丢失时，可在检查点模式的查询端口执行 `curl -fsS http://127.0.0.1:19006/checkpoint-identity`。一次 GET 返回同一份已提交快照的十进制版本号和小写 SHA-256 摘要，两项以一个空格分隔，行尾为换行。摘要覆盖提交的策略原文字节。例如，命令 `if-current 4 5 acme=alice` 的摘要输入只有 `acme=alice`。将两个字段都与预期值核对，即可确认此刻生效的策略。后续发布会改变读数。

在 MoonBit 中，候选快照调用 `snapshot.identity()`，运行中的检查点服务调用 `live.current_identity()`。两个方法都返回 `PolicyIdentity`，可直接比较。[发布回执与检查点恢复联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-identity-results.json)

### 按基准策略的版本和内容发布

两个副本可能都运行版本 3，但一个授权 Alice，另一个授权 Bob。发布时可把生成新策略所依据的版本号和摘要一并提交。检查点示例接受 `if-identity <基准版本> <基准摘要> <目标版本> <策略原文>`。例如，以下命令读取本机副本的基准并生成撤权指令。确认当前版本低于 4 后，将输出的一行写入服务的标准输入。

```sh
base=$(curl -fsS http://127.0.0.1:19006/checkpoint-identity) &&
  printf 'if-identity %s 4 empty\n' "$base"
```

基准版本或原文摘要有一项不匹配，服务就会返回 `identity-mismatch <当前版本>`。此时应重新读取已生效策略，核对变更后再发布。摘要必须是 64 位小写十六进制字符串，整行指令最多 1024 字节。格式错误时返回 `rejected <当前版本>`。

SDK 的 `CheckpointServer::apply` 和 `CheckpointStore::save_if_newer` 接受 `expected_identity`。可直接传入 `live.current_identity()` 的读数，也可以用 `PolicyIdentity::from_sha256(revision, digest)` 校验并构造基准。服务在写入锁内核对基准，失败时抛出 `BaseIdentityMismatch(actual_revision)`。若同时传入 `expected_revision`，服务先核对该版本，两项条件都满足后才判断目标版本是否重复或过期。[双检查点与重启联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-identity-guard-results.json)

如果发布方根据读到的策略生成新策略，可以给检查点更新附上基准版本。假设刚从 `/revision` 读到 `2`，发送 `if-current 2 3 acme=bob` 会在写入锁内核对版本 2，再安装版本 3。另一发布方随后发送 `if-current 2 4 acme=alice` 会收到 `base-mismatch 3`，即使目标版本 4 更高。此时应基于最新策略重新生成候选内容。重试也会核对基准版本。原命令成功后再次发送，回复同样是 `base-mismatch 3`。

SDK 的 `CheckpointServer::apply` 和 `CheckpointStore::save_if_newer` 都接受可选参数 `expected_revision`。候选策略通过校验后，基准不匹配会产生 `BaseRevisionMismatch(expected, actual)`。这一检查先于重复版本和过期版本判断，可与 `reject_conflicts=true` 配合使用。[基准版本与恢复联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-base-results.json)

当多个发布者可能复用同一个版本号时，可在检查点模式下启用冲突检测，例如 `moon run examples/server --target native -- reload-checkpoint order-checkpoint 19006 --strict-revisions`。服务先校验候选策略。对校验通过且版本等于当前版本的更新，策略原文逐字节相同才返回 `current <版本>`，内容不同则返回 `conflict <版本>`。两次发布即使授权效果相同，只要原文字节不同也会报告冲突。冲突时继续使用已安装的策略，发布方可读取 `/revision` 核对版本，修正内容后使用更高版本号发布。

业务代码可向 `CheckpointServer::apply` 或 `CheckpointStore::save_if_newer` 传入 `reject_conflicts=true`，捕获 `ConflictingRevision(revision)`。比较在检查点的写入锁内完成，重启后使用恢复的策略原文比较。默认模式继续按版本号识别重复发布。[冲突与恢复联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-conflict-results.json)

需要跨进程重启保留撤权结果时，可使用文件检查点。首次部署调用 `CheckpointStore::initialize(directory, initial)`，传入初始版本及策略原文，并在初始化结束后调用 `close()`。后续启动使用已有目录。SDK 会先校验快照的长度、格式和 SHA-256 摘要，再调用业务方的 `build` 编译策略。读取或编译失败时，服务在开放监听前报错。

```moonbit
async fn serve_saved_orders(
  directory : String,
  build : (Bytes) -> @authz.Service raise,
  subscribe : (async (@transport.PolicySnapshot) -> @transport.PolicyUpdate) -> Unit,
) -> Unit {
  @transport.with_checkpoint_server(directory, build, live => {
    subscribe(snapshot => live.apply(snapshot))
    live.server.serve(host="127.0.0.1", port=19001)
  })
}
```

异步授权策略使用 `with_checkpoint_async_server`。在回调内运行监听器和更新任务。新版本通过业务校验后，SDK 将版本号和最多 64 KiB 的策略原文写入同目录的临时文件，同步文件内容，原子替换 `policy.snapshot`，再切换服务并返回 `Applied`。编译或写入失败时保留原策略，可修正后重试同一候选版本。

以下命令启动订单示例。第一、二行用于首次部署，重启时只运行第三行。

```sh
mkdir -m 700 order-checkpoint
moon run examples/server --target native -- checkpoint-init order-checkpoint
moon run examples/server --target native -- reload-checkpoint order-checkpoint
```

在标准输入依次提交 `1 acme=alice` 和 `2 empty`。收到 `applied 2` 后终止并重新启动服务，再提交 `1 acme=alice`，服务会返回 `stale 2`，订单仍返回 403。每个运行实例独占一个可信的本地目录。本版验证覆盖进程被强制结束后重启，整机断电恢复和网络文件系统未做验收。[检查点示例](examples/server/checkpoint.mbt) · [传输接口](transport/pkg.generated.mbti)

### 防止重启时恢复已撤销的授权

完整的旧备份也能通过文件摘要校验。如果第 2 版撤销了 Alice 的权限，部署程序应在检查点目录之外保存可信的发布记录。重启时按需选用以下一条命令。第一条允许第 2 版及更新版本，第二条只接受第 2 版且策略原文恰好为 `empty` 的快照。

```sh
moon run examples/server --target native -- reload-checkpoint order-checkpoint 19006 --min-revision 2

digest=$(printf %s empty | sha256sum | cut -d ' ' -f 1)
moon run examples/server --target native -- reload-checkpoint order-checkpoint 19006 --strict-revisions --require-identity 2 "$digest"
```

`CheckpointStore::open`、`with_checkpoint_server` 和 `with_checkpoint_async_server` 都接受 `requirement=MinimumRevision(2UL)` 或 `requirement=ExactIdentity(expected)`。从发布记录构造 `expected` 时，用 `PolicyIdentity::from_sha256` 校验版本对应的 64 位小写十六进制摘要。若不同副本可能在同一版本使用不同策略，请选择精确匹配。

SDK 持有目录锁并校验文件后，在调用 `build` 和启动监听前检查条件。失败时返回 `RevisionBelowMinimum(minimum, actual)` 或 `UnexpectedCheckpoint(actual)`，释放锁并保留原文件。省略条件时沿用原有恢复行为。条件只在打开时检查，后续可以继续发布更新。若使用精确匹配，发布新版本后也要更新下次启动的预期版本和摘要。[检查点恢复联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-startup-guard-results.json)

### 等待副本追上指定版本再接收流量

如果磁盘上的第 6 版仍允许 Alice 读取订单，而第 7 版已撤权，可以让新副本先恢复第 6 版并接收更新，在第 7 版或更高版本提交前暂停鉴权。同步和异步检查点服务都支持 `ready_at_revision=7UL`。该选项使用实例独立的 gRPC 健康状态，与手动控制的 `readiness` 互斥。同时指定两者会在编译策略前返回 `ConflictingReadinessModes`。

```sh
moon run examples/server --target native -- reload-checkpoint order-checkpoint 19006 --ready-at-revision 7 --min-revision 6
```

这里的两个版本号分别控制启动和接流。低于第 6 版时进程退出。恢复第 6 版时，查询端口和更新通道可用，gRPC 健康检查返回 `NOT_SERVING`，直接调用 `Authorization/Check` 返回 `UNAVAILABLE`。提交 `if-current 6 7 empty` 后，服务先安装撤权策略，再报告 `SERVING`。联调配置使用 gRPC 健康检查，关闭了 Envoy 的恐慌模式。只有一个副本时，Alice 在副本未就绪期间收到 503，就绪后收到 403。

通过 `curl -fsS http://127.0.0.1:19006/checkpoint-readiness` 可以读取 `waiting 6 7` 或 `ready 7 7`，依次表示状态、已安装版本和接流所需的最低版本。未启用时返回 `disabled`。SDK 的 `live.revision_readiness()` 返回对应快照或 `None`。

下一次发布前，部署程序可以在控制通道提交 `ready-at 8`，或调用 `live.raise_ready_revision(8UL)`。如果当前版本低于新门槛，后续请求立即停止进入策略。已接收的异步请求默认继续执行，开启 `reject_stale_results` 时会丢弃旧结果，开启 `cancel_stale_checks` 时还会请求取消正在执行的旧检查。重复设置相同门槛有效，降低门槛会返回 `ReadyRevisionRegression`。编译失败、写入失败和排队中的候选都不会改变已安装版本。

接流门槛只在当前实例生效，重启时应从可信发布记录重新指定。只读或已停止更新的实例若落后于门槛，需要重新打开符合要求的检查点才能接流。[版本就绪测试](transport/checkpoint_readiness_wbtest.mbt) · [Envoy 健康检查与重启结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-readiness-results.json)

### 只让版本和策略内容都匹配的副本接流

如果两个副本都报告第 7 版，一个允许 Alice 读取订单，另一个已经撤权，最低版本门槛会让两者都接流。此时可以用 `ready_at_identity=expected` 指定发布记录中的版本和策略负载的 SHA-256 摘要。同步和异步服务均支持此选项，它与 `readiness`、`ready_at_revision` 互斥。

下面的发布目标是第 7 版，策略内容为不含换行的 `empty`。实际部署时，从可信发布记录获取目标，避免用待检查副本自己的快照生成预期摘要。

```sh
digest=$(printf %s empty | sha256sum | cut -d ' ' -f 1)
moon run examples/server --target native -- reload-checkpoint order-checkpoint 19006 --strict-revisions --ready-at-identity 7 "$digest"
```

当版本相同但内容不符时，`GET /checkpoint-readiness` 返回 `waiting 7 7 exact`。两个数字依次是已安装版本和目标版本，响应中不包含摘要。此时 gRPC 健康状态为 `NOT_SERVING`，新的鉴权请求返回 `UNAVAILABLE`，更新通道仍可用。若已安装的版本更高，即使内容相同，也要等部署程序确认该版本。SDK 可通过 `live.revision_readiness()` 读取目标 `exact_identity` 和就绪状态 `ready`。

修复同版本冲突时，使用更高版本发布正确策略。通过标准输入发送 `ready-identity 8 <摘要>`，或调用 `live.advance_ready_identity(expected)`，再提交对应的第 8 版策略。也可以先提交再确认。两者匹配后状态变为 `ready 8 8 exact`。重复确认同一目标有效，同版本更换目标摘要会返回 `target-conflict`，降低目标版本会返回 `threshold-regression`。

重启时需要重新指定目标。`--require-identity` 单独校验启动快照，`--ready-at-identity` 控制接流，写入权限仍由发布通道和写入规则控制。[精确匹配测试](transport/checkpoint_identity_readiness_wbtest.mbt) · [Envoy 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-identity-readiness-results.json)

### 验证双副本发布与撤权

`reload-checkpoint` 默认在回环端口 19001 提供 gRPC 服务。同机运行两个进程时，分别使用独立的检查点目录和端口。例如，第一个进程指定 `19206 --grpc-port 19201`，第二个指定 `19207 --grpc-port 19202`。查询端口可省略，启用时必须与该进程的 gRPC 端口不同。

下面的命令启动两个 MoonBit 鉴权进程、一个 Envoy 和一个测试上游。脚本使用 19000 和 19002 作为网关与上游端口，使用 19201、19202 提供鉴权服务，使用 19206、19207 查询各副本的指标。

```sh
moon build --target native --release examples/server
python3 verification/run.py --rollout-rounds 5 --output checkpoint-rollout.json
```

每轮分别验证健康检查收敛后和下一次探测前的路由行为。脚本读取 Envoy 的逐端点 `rq_total` 增量，核对每个副本实际收到的鉴权请求数，并检查上游收到的身份和请求数。

**健康检查收敛后**，脚本分 16 个阶段，每阶段发送 8 次订单请求。

- **滚动发布**。一台副本落后、摘要不符或离线时，另一台已就绪副本处理全部请求。重启的副本从自己的检查点恢复，匹配发布目标后重新接流。
- **撤权**。只要仍有一个副本按旧授权接流，Alice 就可能继续读到订单。示例先向两个副本下发撤权目标，等旧授权全部退出，再提交撤权策略。没有就绪副本期间请求返回 503。第一台副本安装正确的撤权策略后，请求返回 403。此流程不会取消已经进入策略的请求。

**下一次探测前**，脚本在另一组独立副本上将测试用探测间隔设为 120 秒。Envoy 首次确认两个副本健康后，脚本通过 4 个并发客户端分 6 个阶段发送请求，每阶段 24 次。每阶段结束时都检查探测次数没有增加、Envoy 仍将两个副本列为健康，并逐个核对副本拒绝计数。这样可以复现副本已停止接流、网关仍在向它发请求的情况。

在 Envoy 1.40.2 上连续运行 5 轮的结果如下。

| 测试条件 | 请求数 | 200 | 403 | 503 | 到达上游 |
|---|---:|---:|---:|---:|---:|
| 健康检查收敛后 | 640 | 280 | 240 | 120 | 280 |
| 下一次探测前 | 720 | 120 | 180 | 420 | 120 |

收敛后，未就绪和离线副本收到的鉴权请求数均为 0。延长探测间隔的测试中，120 次成功请求均发生在下发撤权目标之前。两个副本都确认收到撤权目标后，600 次新请求中，420 次由未就绪副本拦下，180 次由已生效的撤权策略拒绝，上游收到 0 次请求。此结果不覆盖下发目标前已进入策略的请求。[五轮逐端点数据](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-refusals-rounds.json) · [完整联调报告](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-refusals-results.json)

### 统一限制运行中的策略更新

多个发布程序共用一个鉴权服务时，可以在服务启动时指定 `write_policy`，让所有发布者都遵守同一条规则。比如第 4 版已撤销 Alice 的权限，旧脚本直接提交 `5 acme=alice` 时，以下配置会返回 `identity-required 4`，保留撤权结果。

```sh
moon run examples/server --target native -- reload-checkpoint order-checkpoint 19006 --write-policy identity --min-revision 4
```

| SDK 的 `write_policy` | 示例的 `--write-policy` | 允许的更新 | 缺少条件或禁止写入时的回执 |
|---|---|---|---|
| `AllowUnconditional` | 省略 | 保留原有行为，可直接提交或附带基准 | 沿用原有回执 |
| `RequireBaseRevision` | `revision` | `if-current` 或 `if-identity` | `revision-required` |
| `RequireBaseIdentity` | `identity` | 只接受 `if-identity` | `identity-required` |
| `ReadOnly` | `read-only` | 继续鉴权和提供查询，拒绝所有更新 | `read-only` |

`CheckpointStore::initialize`、`CheckpointStore::open`、`with_checkpoint_server` 和 `with_checkpoint_async_server` 都接受这项配置。初始化仍会写入首份快照。规则仅作用于当前打开的实例，每次重启都需要重新指定。只读模式仍要获取目录锁，不能让多个实例共用同一目录。

调用 `save_if_newer` 或 `apply` 时，用 `expected_revision` 或 `expected_identity` 传入生成候选策略时采用的基准。缺少必要基准或禁止写入时，SDK 分别抛出 `MissingBaseRevision`、`MissingBaseIdentity` 或 `ReadOnlyCheckpoint`。服务在编译前拒绝这些请求，在写锁内核对基准值。两种要求基准的模式都会拒绝同版本不同原文的更新，即使调用者省略了 `reject_conflicts`。

命令行参数按 `[查询端口] [--grpc-port gRPC端口] [--strict-revisions] [--write-policy 模式] [--max-updates 上限] [--queue-timeout-ms 毫秒数] [--ready-at-revision 接流版本 | --ready-at-identity 版本 摘要] [启动校验条件]` 排列。启动校验核对磁盘快照，写入规则约束运行期间的更新。发布通道仍需限制访问，读取摘要的权限与发布权限应分开管理。[写入规则与重启联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-write-policy-results.json)

### 限制同时处理的策略更新

如果多个发布者同时更新策略，磁盘写入变慢时，已编译的候选策略会排队等待写锁。给 `with_checkpoint_server`、`with_checkpoint_async_server`、`CheckpointStore::initialize` 或 `CheckpointStore::open` 传入 `max_concurrent_updates=4`，可将单个实例中正在编译、排队和提交的更新总数限制为 4。写入仍按顺序提交，鉴权请求继续使用已安装的策略。异步鉴权的 `max_in_flight` 单独生效。

上限必须是正整数，省略时不限并发数。每次打开检查点都要重新指定上限。SDK 先检查写入模式和必要的基准字段，满额时在编译前返回 `UpdateLimitReached(limit)`。提交成功、失败或任务取消都会释放名额。发布者可稍后重试并保留原基准，若基准已变化，应重新读取策略并核对变更。

```sh
moon run examples/server --target native -- reload-checkpoint order-checkpoint 19006 --write-policy identity --max-updates 4
```

订单示例按行串行处理标准输入，可用于核对配置、失败重试和指标。并发测试通过 SDK 同时发起更新，并用 gRPC 检查队列满时的鉴权结果。[并发与取消测试](transport/checkpoint_limit_wbtest.mbt) · [Envoy 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-update-limit-results.json)

### 限制更新等待写锁的时间

上述四个入口都接受 `update_queue_timeout_ms`，可单独设置，也可搭配并发上限。例如，下面的实例最多同时处理 4 个更新，每个更新最多等待写锁 250 毫秒。

```sh
moon run examples/server --target native -- reload-checkpoint order-checkpoint 19006 --write-policy identity --max-updates 4 --queue-timeout-ms 250
```

超时值必须是正整数，省略时一直等待写锁。每次打开检查点都要重新指定。计时从候选策略编译完成、发现写锁被占用时开始。即使事件循环繁忙，SDK 也会在拿到锁后核对实际等待时间。超过时限的更新返回 `UpdateQueueTimeout(ms)` 并释放并发名额，不会在稍后写入。重试时应携带原基准，以便发现等待期间其他发布者提交的变更。

这个时限只覆盖排队。策略编译、已开始的文件提交和关闭实例所需的时间单独计算，调用方收到结果的时间可能晚于设定值。异步鉴权请求仍使用独立的 `policy_timeout_ms`。[写锁竞争与 gRPC 测试](transport/checkpoint_queue_wbtest.mbt) · [启动配置与 Envoy 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-queue-timeout-results.json)

### 停止策略发布并交接检查点

替换副本前，可以先停止接收新策略，让已接收的更新完成，再核对最终版本。同步和异步服务都可调用 `live.drain_updates(timeout_ms=5000)`，直接管理检查点时调用 `store.drain_updates(timeout_ms=5000)`。等待期间，鉴权仍按当前已提交的策略执行，已经排队的更新仍有机会生效。

- 返回 `true` 表示所有已接收的更新都已结束。更新可能因基准冲突、排队超时或存储故障而失败，交接前应比较 `live.current_identity()` 与发布记录。
- 返回 `false` 表示仍有更新未结束。可再次调用同一方法等待。省略 `timeout_ms` 会一直等待，传入 0 或负数会立即检查。超时或取消等待都不会取消写入任务，也不会恢复发布。
- 从首次调用起，当前实例在编译前拒绝新更新并返回 `UpdatesDraining`。目录锁保留到 `close()` 或服务回调退出。重新打开检查点后，新的实例按启动配置接收更新。

订单示例接受标准输入命令 `drain-updates` 或 `drain-updates 5000`。可选参数为非负十进制毫秒数。回执 `updates-drained 6` 表示最终版本为 6，`updates-pending 6` 表示当前版本为 6，仍有任务未结束。后续更新收到 `draining 6`。示例串行读取命令，等待未完成写入的场景由并发 SDK 测试覆盖。

交接时，先用 `/checkpoint-identity` 核对最终快照，再按部署流程将旧副本移出流量并关闭。新副本可用 `--require-identity` 校验同一快照后启动。停止发布不会改变 gRPC 就绪状态。[并发交接测试](transport/checkpoint_drain_wbtest.mbt) · [Envoy 交接验证](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-drain-results.json)

### 查看副本的写入模式和更新结果

给 `reload-checkpoint` 指定查询端口后，执行 `curl -fsS http://127.0.0.1:19006/metrics`。例如，部署时要求核对完整基准，采集结果中应出现 `envoy_ext_authz_checkpoint_write_policy{mode="identity"} 1`。即使还没有发布过更新，也能核对该副本的写入模式。

| 指标 | 含义 |
|---|---|
| `envoy_ext_authz_checkpoint_write_policy` | 当前模式的值为 1。`mode` 取 `unconditional`、`revision`、`identity` 或 `read_only`，表示实例的 `write_policy`。单次调用的冲突检测选项另行生效。 |
| `envoy_ext_authz_checkpoint_update_limit` | 实例的并发更新上限。指标值 0 表示未配置上限。 |
| `envoy_ext_authz_checkpoint_queue_timeout_ms` | 等待写锁的时限，单位为毫秒。指标值 0 表示未配置时限。 |
| `envoy_ext_authz_checkpoint_updates_queued` | 正在等待写锁的更新数，已计入进行中的更新数。 |
| `envoy_ext_authz_checkpoint_updates_draining` | 停止接收更新后保持为 1。此时若 `updates_in_flight` 为 0，说明已接收的更新都已结束。 |
| `envoy_ext_authz_checkpoint_updates_in_flight` | 正在编译、排队或提交的更新数。 |
| `envoy_ext_authz_checkpoint_updates_in_flight_peak` | 本次打开检查点以来的并发更新峰值。 |
| `envoy_ext_authz_checkpoint_updates_total` | 按 `outcome` 累计已结束的更新，每次调用只记一个结果。 |
| `envoy_ext_authz_checkpoint_readiness` | 启用自动接流条件时，按 `mode` 和 `state` 输出四条序列，当前状态为 1，其余为 0。 |
| `envoy_ext_authz_checkpoint_rejected_total` | 按 `mode` 和 `reason` 累计因检查点未就绪而在策略执行前拒绝的鉴权请求。 |

调用 `live.revision_readiness()` 获取快照后，使用 `state()` 诊断副本状态，使用 `prometheus_text()` 导出就绪指标。最低版本模式为 `minimum`，精确匹配模式为 `exact`。未启用自动接流时，示例省略这组指标。

| SDK 状态 | 指标中的 `state` | 含义 |
|---|---|---|
| `TargetSatisfied` | `ready` | 已满足接流条件。最低版本模式下，更高版本也满足条件。 |
| `BehindTarget` | `behind` | 已安装版本低于目标版本。 |
| `AheadOfTarget` | `ahead` | 已安装版本高于精确目标，等待部署程序确认新版本。 |
| `DigestMismatch` | `digest_mismatch` | 版本相同，策略摘要与精确目标不符。 |

就绪快照的 `rejected_behind`、`rejected_ahead` 和 `rejected_digest_mismatch` 分别对应 `reason="behind"`、`reason="ahead"` 和 `reason="digest_mismatch"`。计数按请求到达时的原因累加，副本恢复就绪后保留，重启后清零。健康探测、业务策略返回的 403 和 Envoy 因没有健康端点而直接返回的 503 均不计入。

排查发布期间的 503 时，可以按副本和原因查询最近 5 分钟的拒绝次数。

```promql
sum by (instance, reason) (increase(envoy_ext_authz_checkpoint_rejected_total[5m]))
```

计数器区分成功提交 `applied`、重复版本 `current`、过期版本 `stale` 和版本冲突 `conflict`。缺少基准会计入 `revision_required` 或 `identity_required`，基准不符会计入 `revision_mismatch` 或 `identity_mismatch`。其余结果为只读拒绝 `read_only`、停止发布后拒绝更新 `drain_rejected`、并发满额 `overloaded`、等待写锁超时 `queue_timeout`、候选过大或编译失败 `invalid_candidate`、存储失败 `store_error` 和任务取消 `cancelled`。

业务代码可以调用 `live.update_metrics()` 或 `store.update_metrics()` 获取快照，再用 `prometheus_text()` 导出。统计范围是当前实例的 `apply` 和 `save_if_newer` 调用。重新打开检查点后计数归零。启动恢复、指标查询和示例在调用 SDK 前拒绝的格式错误指令均不计入。指标不包含用户、策略原文、摘要、文件路径或版本号。核对发布内容仍用 `/checkpoint-identity`。[检查点指标与写入故障联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-metrics-results.json)

## 用 Prometheus 观察鉴权结果

在服务启动时创建一个 `CheckMetrics`，用 `with_metrics` 把它接到同步或异步策略上。调用 `metrics.snapshot()` 可以读取各项 `UInt64` 计数，现有的 HTTP 管理端点可用 `metrics.prometheus_text()` 输出 Prometheus 文本。同一事件循环内可以共享计数器。热更新时给新旧策略传入同一个实例，计数会跨策略版本累计。进程重启后从零开始。

```moonbit
fn observe_orders(service : @authz.Service) -> (@authz.Service, @authz.CheckMetrics) {
  let metrics = @authz.CheckMetrics::new()
  (service.with_metrics(metrics), metrics)
}
```

| 指标 | 记录内容 |
|---|---|
| `envoy_ext_authz_checks_total{outcome="…"}` | 每次结束的 SDK 检查计入一项。放行、401、403 对应 `allowed`、`unauthenticated`、`forbidden`。输入错误、输入超限、无效策略输出、策略不可用和异步取消分别对应 `invalid_request`、`request_too_large`、`invalid_decision`、`policy_unavailable`、`cancelled`。 |
| `envoy_ext_authz_checks_in_flight` | 已进入 SDK、尚未结束的检查数，含正在等待后端的异步策略。 |
| `envoy_ext_authz_checks_in_flight_peak` | 同一 `CheckMetrics` 实例自创建以来同时执行的最大检查数，对应快照的 `peak_in_flight`。 |

这些统计覆盖 `Service::check` 和 `AsyncService::check`。网关提前拒绝、服务未就绪、gRPC 消息在传输层超限、并发名额耗尽等情况，可结合 Envoy 指标和访问日志定位。已开始的异步策略在等待时被取消会计入 `cancelled`。如果策略一直同步运行并在超时后返回，SDK 记录策略结果，网关仍可能返回 503。指标只使用固定的结果标签，路径、租户、用户、请求头和错误详情均不会进入时间序列。[Envoy 过滤器统计](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter#statistics)

运行 `moon run examples/server --target native -- metrics`，再在另一个终端运行 `curl -fsS http://127.0.0.1:19006/metrics`。示例在独立的回环端口暴露指标，gRPC 鉴权仍监听 19001。经示例网关读取订单可观察放行和拒绝计数，请求 `/maintenance` 可观察策略故障。采集指标本身不触发鉴权。异步目录示例使用 `moon run examples/server --target native -- async --metrics` 开启同一指标端点。两次采集之间即使所有检查都已结束，峰值仍然保留。[指标端点示例](examples/server/metrics.mbt) · [Prometheus 文本格式](https://prometheus.io/docs/instrumenting/exposition_formats/)

## 将鉴权事件关联到分布式追踪

在同步或异步服务的 `allowed_headers` 中加入 `traceparent`，策略即可通过 `request.trace_parent()` 读取入站 W3C 版本 `00` 的追踪上下文。用 `trace_id` 关联同一条调用链，用 `parent_id` 关联发送方的 span。`trace_flags` 保留整个标志字节，`sampled()` 读取最低位。标识和采样建议可由客户端填写，订单权限仍由已验证的凭据决定。[W3C Trace Context](https://www.w3.org/TR/trace-context/#traceparent-header)

```moonbit
fn incoming_trace_id(request : @authz.Request) -> String? {
  request.trace_parent().map(parent => parent.trace_id)
}
```

对于已经解码的请求，未选取该头、缺少该头、单个值格式错误、ID 全零或版本不支持时返回 `None`。从其他 HTTP 框架取得单个字段值时可以直接调用 `TraceParent::parse(value)`。SDK 的请求解码规则仍然适用，例如重复的已选原始头会在进入策略前被拒绝。

运行 `moon run examples/server --target native -- trace` 启动示例。经网关发送带有 `traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01` 的订单请求，可在鉴权服务的标准输出中找到对应记录。示例在后台写入已解析的标识及采样位。日志队列最多容纳 128 条，队列满时丢弃新记录，策略无需等待日志写入。

## 运行订单示例

```sh
moon update
moon test --target native
moon build --target native --release examples/server
python3 verification/run.py
```

最后一条命令在 Linux 启动真实 Envoy、授权服务和测试上游，覆盖 `simple`、`trace`、`tenant`、`async`、`route`、`readiness`、`bearer`、`bearer-no-store`、`problems`、`credentials`、`api-key`、`paired-credentials`、`session`、`mtls`、`principal`、`jwt`、`scopes`、`scope-array`、`roles`、`order-access`、`recent-auth`、`recent-mfa`、`reload`、`reload-versioned`、`reload-checkpoint`、`metrics` 以及服务侧网关身份验证。脚本需要 Python 3、PyYAML、OpenSSL 命令行工具、支持 HTTP/2 的 curl 和 Envoy 1.40.2，可用 `--envoy` 指定 Envoy 可执行文件。证书、私钥和 JWKS 均在临时目录中生成，结束后删除。测试占用本机端口 19000–19006，以及为管理接口和凭据验收上游随机分配的回环端口。[网关配置](verification/envoy.yaml) · [MoonPolicyKit 授权示例](examples/server/policy.mbt)

`route` 验收使用 `Host: orders.example.test`，会在调整网关配置后重复发送同一请求。`readiness` 验收则启动两个鉴权实例，检查网关识别的健康实例数，以及第一个实例停止接流、退出后订单请求能否到达上游。单独运行 `moon run examples/server --target native -- readiness` 后，在标准输入逐行输入 `ready`、`drain`、`ready` 即可暂停和恢复接流。输入完整一行 `retire` 会永久摘流，之后输入 `ready` 仍保持不就绪。关闭标准输入后示例进程退出。可在 `readiness` 后传入第二个实例的端口。[就绪控制示例](examples/server/readiness.mbt) · [就绪探测验收结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/readiness-results.json)

在 `async` 模式中，授权服务先验证演示凭据，再向固定的本机权限目录查询该主体所属租户。请求使用 `GET /allow/alice` 或 `GET /allow/bob`，目录只接收主体标识。目录返回 404 表示该主体没有授权，目录停机、响应不合法或查询超时则报告服务故障。联调脚本会挂起 Alice 的查询，检查 Bob 能否同时访问自己的订单，以及名额用尽时新请求是否抵达目录或上游。示例凭据仅供本机演示。[目录策略](examples/server/directory.mbt) · [异步验收结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/async-results.json)

## 历史版本的联调结果

`verification` 下保留了各版本当时的实测结果。rc.1 的 `linux-results.json` 含 11 个场景和延迟基线，rc.2 的 `async-results.json` 含 23 个场景，rc.3 的 `route-results.json` 含 32 个场景，rc.4 的 `readiness-results.json` 含 41 个场景，rc.5 的 `bearer-results.json` 含 46 个场景，rc.6 的 `mtls-results.json` 含 55 个场景。rc.7 通过了 70 个场景，其中 15 个覆盖网关身份、吊销及服务侧入口路由。[rc.7 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/gateway-identity-results.json)

rc.8 通过了 81 个场景。新增的 11 个客户端身份场景中，获准的读取请求到达上游，缺证书、不受信 CA 和缺少 URI SAN 的连接在 TLS 握手阶段被拒绝。持有效证书的其他工作负载，以及请求管理权限的只读工作负载，均收到 HTTP 403。[rc.8 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/source-principal-results.json)

rc.9 通过了 98 个场景。新增 17 个 JWT 场景中，3 个获准请求把确认的身份送到上游，均未携带原始令牌。Envoy 的 JWT 过滤器拦截 8 个请求，MoonBit 策略另拒绝 6 个请求。报告保留了两种拒绝对应的 Envoy 日志原因。[rc.9 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/jwt-claims-results.json)

rc.10 通过了 117 个场景。新增 19 个 OAuth 权限场景中，5 个请求获准，12 个请求因策略拒绝返回 403，2 个请求因路由权限配置缺失或有误返回 503。收紧同一路由的权限要求后，原先可用的只读令牌也被拒绝。[rc.10 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/oauth-scopes-results.json)

rc.11 通过了 133 个场景。新增 16 个角色授权场景中，3 个获准请求向上游传递了确认的身份，并移除了原始凭据。12 个请求因角色、主体或租户不符合要求返回 403，1 个请求因签名错误返回 401。这 13 个请求均未到达上游。[rc.11 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/jwt-roles-results.json)

rc.12 通过了 150 个场景。新增 17 个热更新场景使用同一进程和同一网关。租户读者从 Alice 改为 Bob 后，Alice 的下一次读取返回 403，Bob 获准读取同一订单。4 次无效更新均保留了上一次生效的权限表。关闭示例后网关返回 503，上游收到的请求数没有增加。[rc.12 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/policy-reload-results.json)

rc.13 通过了 163 个场景。新增 13 个版本更新场景中，版本 2 撤权后，迟到的版本 1 和内容冲突的版本 2 均未恢复 Alice 的权限。版本 3 的无效快照被拒绝，修正后以同一版本重新提交成功。8 个被拒绝的订单请求均未到达上游。[rc.13 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/versioned-policy-results.json)

rc.14 通过了 174 个场景。新增 11 个检查点场景使用同一台 Envoy。撤权后强制结束并重启鉴权进程，Alice 再次读取订单仍收到 403。随后授予 Bob 读取权限，收到更新回执后立即强制结束进程，重启后 Bob 仍能访问。检查点缺失或校验失败时，进程以非零状态退出，网关返回 503，两次请求均未到达上游。[rc.14 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/checkpoint-results.json)

rc.15 通过了 179 个场景。新增验收分别触发 200、401、403 和 503，四种结果各自增加对应计数一次。只有 200 到达上游，上游收到确认的身份和已移除凭据的请求。重复抓取指标、访问未知路径以及使用错误的 HTTP 方法均未改变计数。[rc.15 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/check-metrics-results.json)

rc.16 通过了 185 个场景。新增的 6 个场景用同一组请求头比较两种配置。默认配置下，上游收到了四个凭据头。启用清理后，上游收到了确认的身份和原订单引用，四个凭据头的出现次数均为零。只带有效 API key 的请求也能放行。API key 缺失或无效时返回 401，Bob 的 key 读取 Alice 的订单时返回 403，三个请求均未到达上游。[rc.16 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/credential-headers-results.json)

rc.17 通过了 191 个场景。启用结构化拒绝响应后，GET 请求的 401 和 403 均返回 `application/problem+json` 和 `Cache-Control: no-store`，只有 401 携带 Bearer 认证提示。HEAD 请求收到相同的 401 响应头，连接上实际发送的正文字节数为零。获准的订单请求到达上游，策略服务故障仍由网关返回 503。[rc.17 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/denial-problem-results.json)

rc.18 在 Envoy 1.40.2 上通过了 197 个场景。新增的 6 项检查覆盖订单响应和追踪日志。5 次请求中，有效追踪标识对应的 200、403 和 401 各产生一条日志；合法用户在标识缺失或格式错误时仍能读取订单。这两次请求均未写入追踪日志。[rc.18 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/trace-context-results.json)

rc.19 在 Envoy 1.40.2 上通过了 203 个场景。新增的 6 项检查中，Alice 使用混合大小写方案名和多个分隔空格后读到了订单，上游收到身份且没有收到原始凭据。Bob 访问同一订单得到 403。另 4 项凭据校验失败均返回 401，响应各带一条 Bearer 认证提示。[rc.19 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/bearer-token-results.json)

rc.20 在 Envoy 1.40.2 上通过了 213 个场景。新增的 10 次订单请求中，只有签名有效、开关为布尔值 `true` 且租户匹配的一次到达上游。开关为 `false`、类型错误、字段缺失或跨租户读取共得到 8 次 403；签名无效的请求由 JWT 过滤器返回 401。[rc.20 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/jwt-boolean-results.json)

rc.21 在 Envoy 1.40.2 上通过了 225 个场景。新增的 12 次请求中，读取订单详情和审计记录各成功一次，两次均向上游传递了确认的身份并移除了原始凭据。其余请求均在网关终止：权限不满足或跨租户返回 403，签名无效返回 401，路由缺少权限配置返回 503。本次验收使用本地签发的测试 JWT。[rc.21 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/jwt-scope-array-results.json)

rc.22 在 Envoy 1.40.2 上通过了 233 个场景。新增的 8 次会话请求中，只有 Alice 的唯一有效会话到达上游。上游收到确认的用户身份和订单引用，Cookie 和 Authorization 头的数量均为零。6 次凭据缺失或无效返回 401，Bob 的有效会话因缺少订单权限返回 403。[rc.22 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/session-cookie-results.json)

rc.23 在 Envoy 1.40.2 上通过了 245 个场景。新增的 12 次审计请求分别使用字符串和数组声明。持有必需权限和任一审计权限的 4 次请求到达上游，缺少权限或跨租户的 6 次请求返回 403，候选权限配置错误的 2 次请求返回 503。[rc.23 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/alternative-scope-results.json)

rc.24 在 Envoy 1.40.2 上通过了 254 个场景。新增的 9 次请求中，近期已认证的 Alice 成功读取本租户订单，上游收到了确认的身份。认证时间过早、在未来、类型或精度不符、仅提供签发时间以及跨租户读取共返回 7 次 403；签名无效由网关返回 401。[rc.24 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/recent-auth-results.json)

rc.25 在 Envoy 1.40.2 上通过了 258 个场景。双副本测试中，主实例收到 `retire` 后紧接着收到 `ready`，网关仍只识别到一个健康副本，8 次订单请求均成功。暂停剩余副本后，8 次请求全部返回 503，上游收到零次请求；恢复该副本后，接下来的 8 次请求全部成功。[rc.25 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/retirement-results.json)

rc.26 在 Envoy 1.40.2 上通过了 263 个场景。启用拒绝响应缓存控制后，GET 的 401、403 和 HEAD 的 401 均携带一条 `Cache-Control: no-store`，正文字节数均为零。两个 401 同时携带 Bearer 认证提示。获准请求到达上游，策略故障返回 503。[rc.26 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/denial-cache-results.json)

rc.27 在 Envoy 1.40.2 上通过了 266 个场景。近期认证示例使用 SDK 的时间窗口检查。签名令牌中的认证时间为负数、2⁵³ 或空值时，网关均返回 403，上游收到零次请求。[rc.27 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/authentication-age-results.json)

rc.28 在 Envoy 1.40.2 上通过了 277 个场景。新增的 11 次近期多因素认证请求中，1 次本租户读取成功，9 次策略拒绝返回 403，1 次签名错误返回 401。上游只收到获准的请求。[rc.28 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/recent-mfa-results.json)

rc.29 在 Envoy 1.40.2 上通过了 283 个场景。对照服务将 `api-key` 转发到上游；启用凭据清理的三个获准请求中，上游收到的 `api-key` 均为零。缺少指定密钥头返回 401，用户无订单权限返回 403，两次请求均未到达上游。[rc.29 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/api-key-results.json)

rc.30 在 Envoy 1.40.2 上通过了 288 个场景。新增的五次双凭据请求中，只有同一获准用户的两项有效凭据通过检查，上游收到用户身份，两种凭据头的数量均为零。缺少任一凭据或身份不一致返回 401，有效用户无订单权限返回 403。[rc.30 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/consumed-credentials-results.json)

rc.31 在 Envoy 1.40.2 上通过了 290 个场景。两项授权检查同时等待权限目录时，当前并发和峰值均为 2；请求全部完成后，当前并发回到 0，峰值仍为 2。[rc.31 联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/peak-in-flight-results.json)

rc.33 在 Envoy 1.40.2 上通过了 301 个联调场景。两个鉴权进程各运行两个监听器，每个进程最多同时接收 3 个检查。两个进程共接收 6 个阻塞请求，超额请求返回 503，权限目录和订单上游均收到零次额外调用。释放后，四个监听器成功转发了两个租户的 192 次请求。[完整联调结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/shared-capacity-results.json)

独立重复 5 轮过载和副本替换，每轮均观察到健康端点数依次为 4、2、0、2。全部离线时，每轮 12 次订单请求均得到 503；替换副本加入后，每轮 12 次均得到 200。复现时，在 Linux 构建示例后运行 `python3 verification/run.py --capacity-rounds 5 --output _build/replica-recovery.json`。[五轮逐场景结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/replica-recovery-results.json)
