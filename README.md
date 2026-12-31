# envoy_ext_authz

用 MoonBit 编写授权策略，让 Envoy 在转发请求前调用它。SDK 实现 Envoy v3 gRPC 的 `/envoy.service.auth.v3.Authorization/Check`。网关提交请求属性，策略决定是否允许访问。放行时，SDK 可以用核验后的用户身份覆盖调用方填写的请求头，并移除原始凭据。

[接入服务](#接入服务) · [接入指南](GUIDE.md) · [测试与复现](#测试与复现) · [部署与兼容性](#部署与兼容性) · [性能实测](#性能复现) · [Apache-2.0](LICENSE)

## 用真实网关验证三个场景

在 Linux 上准备 MoonBit Native、Envoy 1.40.2、Python 3、PyYAML、支持 HTTP/2 的 curl 和 OpenSSL。工具链版本、下载地址及校验值见 [Linux CI](https://github.com/python123-ops/envoy_ext_authz/blob/main/.github/workflows/verify.yml)。在仓库根目录执行下列命令。

```sh
moon update
moon test --target native
moon build --target native --release examples/server
python3 verification/run.py --showcase --output _build/showcase.json
```

脚本在回环接口启动 Envoy、MoonBit 鉴权服务和测试上游，按需启动权限目录并临时签发测试证书。测试使用本机端口 19000–19006，无需外部账户。任一断言失败，命令以非零状态退出。

| 场景 | 观察结果 |
|---|---|
| 多租户订单 | Alice 读取自己租户的订单成功。即使自称 Bob，她读取 Bob 的订单仍得到 403。上游只收到核验后的身份。 |
| 服务间授权 | 订单读取服务持有效客户端证书时可以查询订单。其他服务即使提交相同身份头也被拒绝。缺少证书时 TLS 握手失败。 |
| 在线撤权 | 让权限查询停在目录中，再安装撤权策略。旧查询返回的允许结果被丢弃，本次请求得到 503。新请求得到 403，Bob 的访问不受影响。 |

只看[订单场景](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/tenant-demo-results.json)时运行 `python3 verification/run.py --demo`。13 次请求中，上游只收到 5 次获准请求，均未携带 `Authorization`。6 次业务拒绝在 Envoy 日志中记为 `ext_authz_denied`，超时和离线两次故障记为 `ext_authz_error`。测试还检查了重复身份头、冲突凭据、拒绝响应的缓存控制和服务恢复。

[三组场景的逐项结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/showcase-results.json) · [完整联调](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/release-results.json) · [五轮撤权与发布回归](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/release-rollouts.json) · [五轮容量与副本恢复](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/release-capacity.json)

## 接入服务

本页示例使用源码 `0.1.0-rc.64`。已发布的 [Mooncakes rc.1](https://mooncakes.io/docs/python123-ops/envoy_ext_authz) 提供早期同步接口。使用当前版本时，在空目录中运行下列命令，然后写入三个文件。

```sh
git clone https://github.com/python123-ops/envoy_ext_authz.git sdk
mkdir orders
```

### `orders/moon.mod`

```moonbit
name = "example/orders"
version = "0.1.0"
preferred_target = "native"

import {
  "python123-ops/envoy_ext_authz@0.1.0-rc.64",
}
```

### `orders/moon.pkg`

```moonbit
supported_targets = "native"

import {
  "python123-ops/envoy_ext_authz" @authz,
  "python123-ops/envoy_ext_authz/transport",
}

pkgtype(kind: "executable")
```

### `orders/main.mbt`

```moonbit
async fn main {
  let service = @authz.Service::new(
    req => {
      guard req.bearer_token() == Some("alice-demo") else { return Deny(401) }
      guard req.http_method == "GET" &&
        req.path == "/tenants/acme/orders/1" else { return Deny(403) }
      Allow([("x-authenticated-user", "alice")])
    },
    allowed_headers=[],
    identity_headers=["x-authenticated-user"],
  ).with_consumed_credentials(["authorization"])
  @transport.serve(service, host="127.0.0.1", port=19001)
}
```

在这两个目录的父目录执行下列命令。服务会在回环端口 19001 等待 Envoy 的 gRPC 请求。演示用的固定令牌只用于本机测试。部署时应调用现有的凭据验证函数，从验证结果取得身份。

```sh
moon work init sdk orders
moon -C orders run . --target native
```

从仓库根目录运行 `python3 verification/check_package.py` 可验证完整接入过程。脚本将 SDK 打包、解压到独立工作区，使用上面三个代码块构建订单服务，再通过真实 Envoy 检查放行、拒绝和身份传递。

`Service` 适合读取本地公钥、内存关系表或定期更新的快照。调用方需要管理监听器和优雅停机时，可通过 `@transport.new_server(service)` 获取已设置单消息上限的 `GrpcServer`。[公共接口](pkg.generated.mbti) · [传输接口](transport/pkg.generated.mbti)

| 策略结果 | 网关行为 |
|---|---|
| `Allow(headers)` | 将本次给出的身份头覆盖写入上游。对声明过但本次未给出的身份头，要求 Envoy 删除客户端值。 |
| `Deny(401)`、`Deny(403)` | 将鉴权拒绝返回客户端，上游收不到请求。 |
| `Unavailable`、无效策略输出、服务超时或停机 | 走 gRPC 或网关错误路径。随附配置在这些情况下拒绝转发并返回 503。 |

[接入指南](GUIDE.md) 包含路由权限、JWT 声明、证书身份、异步目录、热更新、检查点恢复、旧查询清理和 Prometheus 指标。可直接查看[订单策略](examples/server/policy.mbt)、[服务入口](examples/server/main.mbt)和[网关配置](verification/envoy.yaml)。

## 测试与复现

`0.1.0-rc.64` 在 Windows 和 Linux 上分别通过 241 项 Native 测试。在同一份 Release 构建上，Envoy 1.40.2 完整联调通过 533 项。前面的 52 项演示选自完整联调。另行重复五轮发布和撤权检查，每轮 85 项。容量与副本恢复每轮 43 项，也重复五轮。演示和重复检查与完整联调有重叠，数量分开统计。

构建示例后，以下命令应逐条运行。可用 `--envoy` 指定 Envoy 可执行文件。各报告记录工具版本、服务与配置文件摘要、复现命令和逐项观察结果。

```sh
python3 verification/run.py --samples 500 --concurrency 8 --output _build/full.json
python3 verification/run.py --rollout-rounds 5 --output _build/rollouts.json
python3 verification/run.py --capacity-rounds 5 --output _build/capacity.json
```

[Linux CI](https://github.com/python123-ops/envoy_ext_authz/actions/workflows/verify.yml) 检查格式、编译警告、公开接口文件和原生测试，再验证独立项目、三组演示及完整联调。每次通过后，可在运行记录的 `envoy-verification` 附件中下载经过验证的 SDK 压缩包和三份报告。

同步和异步 gRPC 测试分别发送 65,535、65,536、65,537 字节的有效消息。超过上限 1 字节时，服务返回 gRPC 状态 8，策略没有被调用。同一连接随后还能处理正常请求。

## 部署与兼容性

- 已验证的组合为 MoonBit `1.0.0-rc1+3c0520448`、moonrpc `0.22.3`、MoonPolicyKit `0.2.0` 和 Envoy `1.40.2` 的 HTTP ext_authz 过滤器。Native 单元测试覆盖 Windows 和 Linux，网关联调在 Linux 运行。Istio 和 Envoy Gateway 提供同协议接入点，本版本的实测对象是独立 Envoy。[Istio 对接文档](https://istio.io/latest/docs/tasks/security/authorization/authz-custom/) · [Envoy Gateway 对接文档](https://gateway.envoyproxy.io/docs/tasks/security/ext-auth/)
- 策略读取 HTTP 方法、Envoy 提供的原始请求目标（可能含查询串）和显式选定的小写请求头。`with_context` 可读取指定的路由配置键，`with_attributes` 还读取 `source.principal`。`with_jwt_claims` 读取选定的 JWT 顶层字符串，`with_jwt_fields` 还可读取顶层字符串数组。请求体、网络层过滤器和路由重写不在本版接口范围内。按 URL 授权时，策略与业务服务应采用一致的路径解释规则。
- 使用 `encode_raw_headers: true` 保留独立的原始头。重复的策略输入头和重复的鉴权头会被拒绝。旧版字符串映射已合并同名值，SDK 会拒绝含逗号的 Authorization 值；合法 Digest 凭据请使用原始头模式。
- 身份输出仅接受声明过的 `x-auth-*` 或 `x-authenticated-*` 小写名称。业务上游只信任这些头，并限制直接访问上游的网络路径。随附配置拒绝带下划线的请求头，以适配会对头名作归一化的后端。
- 默认监听使用本机明文 HTTP/2，适用于可信的本地 Envoy。跨主机时可显式启用 TLS 1.3 和客户端证书验证。64 KiB 限额作用于单条消息和 SDK 解码输入，moonrpc 对压缩输入和多条消息的缓冲不提供整条连接的内存硬上限。

## 性能复现

在 Linux 上构建示例并运行成对压测：

```sh
moon build --target native --release examples/server
python3 verification/run.py --benchmark-rounds 4 --samples 2000 --concurrency 8 --output _build/envoy-latency.json
```

每轮分别测试启用同步租户鉴权和关闭 ext_authz 的网关，两组的先后顺序逐轮交替。每组重新启动 Envoy，先预热 64 次，再由 8 个客户端发送 2,000 次请求。计时覆盖客户端到网关、Python 测试上游及响应校验。脚本逐次检查 HTTP 状态和上游返回的身份。省略 `--benchmark-rounds` 可运行完整联调，`--samples` 大于零时额外测量一组开启与关闭鉴权的请求。

rc.64 在 WSL2 回环环境、Envoy 1.40.2、两个 Envoy 工作线程下完成 4 轮，共记录 16,000 次请求，错误数为零。下表取四轮各组指标的中位数。两组 P99 中位数相差 0.145 ms，开启鉴权时吞吐低约 7.4%。这是本机短测结果，未测跨主机部署和持续负载。[本次原始结果](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/paired-benchmark-results.json) · [rc.1 同步策略基线](https://github.com/python123-ops/envoy_ext_authz/blob/main/verification/linux-results.json)

| 网关配置 | 吞吐（请求/秒） | P95（ms） | P99（ms） |
|---|---:|---:|---:|
| 开启租户鉴权 | 2,409.1 | 5.154 | 6.423 |
| 关闭外部鉴权 | 2,601.1 | 5.075 | 6.278 |

## 实现与开源来源

本项目采用 [Apache-2.0](LICENSE)。SDK 用 MoonBit 实现请求解析、策略接口、响应编码与授权服务的生命周期管理。协议依据 [Envoy v3 外部鉴权规范](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto) 和 [Envoy 1.40.2 的协议定义](https://github.com/envoyproxy/envoy/tree/v1.40.2/api/envoy/service/auth/v3)。SDK 为原创实现，传输层复用 moonrpc，示例的租户关系检查由 MoonPolicyKit 完成。

[模块清单](moon.mod) 中的直接依赖均声明 Apache-2.0 许可证。

| 用途 | 依赖与源码 |
|---|---|
| HTTP/2、gRPC 服务与 protobuf 编解码 | [moonrpc 0.22.3](https://github.com/moonbitstack/moonrpc)、[moonvar 0.3.1](https://github.com/moonbitstack/moonvar) |
| 异步任务、网络和文件操作 | [async 0.22.5](https://github.com/moonbitlang/async) |
| 证书、TLS 与检查点摘要 | [mooncred 0.8.1](https://github.com/moonbitstack/mooncred)、[moontls 0.10.2](https://github.com/moonbitstack/moontls)、[mooncrypt 0.5.2](https://github.com/moonbitstack/mooncrypt) |
| 示例中的租户成员关系与订单读取权限 | [MoonPolicyKit 0.2.0](https://github.com/jhshuai/MoonPolicyKit) |

[开发记录](https://github.com/python123-ops/envoy_ext_authz/commits/main/) · [历史联调](GUIDE.md#历史版本的联调结果)
