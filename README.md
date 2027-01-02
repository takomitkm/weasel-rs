# transport/ncalrpc：Named Pipe → ncalrpc 移植

本分支把 weasel-rs 全部进程间传输从 Named Pipe 换成 Windows RPC 运行时（ncalrpc 协议序列）。
`ipc-core` / `data_frame` / `codec` / 握手协议零改动——传输层以 `AsyncRead + AsyncWrite`
接缝替换。项目本体介绍与构建方式见 `master` 分支 README。

## 传输层文件地图

| 文件 | 角色 |
|---|---|
| `common/rpcidl/weasel_rpc.idl` | 客户端接口（`Wcl*`）：`[context_handle]`、`WclOpen/Send/Receive/Close/QueryServerPid/Ping` |
| `common/rpcidl/weasel_rpc_srv.idl` | 服务端接口（`Wsr*`）：与客户端 wire 等价（同 UUID/版本），拆两份以避开 client stub 与 manager 重名 |
| `common/rpcidl/weasel_rpc_client.c` | 绑定（`RpcStringBindingComposeW`/`RpcBindingFromStringBindingW`/`RpcBindingSetAuthInfoExW`，WINNT + PKT_PRIVACY）与 MIDL 存根异常的 SEH 封装 |
| `common/rpcidl/weasel_rpc_server.c` | `RpcServerUseProtseqEpW`/`RpcServerRegisterIfEx`（`RPC_IF_ALLOW_SECURE_ONLY \| RPC_IF_AUTOLISTEN`）、安全回调（`RPC_CALL_ATTRIBUTES_V2_W`）、连接表与推送队列 |
| `common/src/ncalrpc.rs` | `RpcStream`（AsyncRead/AsyncWrite）、`PipeListener`、endpoint 命名 `weasel-rs-<组件>-<用户SID>-<登录SID>`、per-endpoint SID 白名单 |

## np 有、ncalrpc 没有对应物的能力（代码内统一标注 `TODO(RPC-GAP: …)`）

1. **`kernel-acl-inspection`**（`common/tests/rpc_security_and_cancellation.rs`）
   np 端点是内核对象：安全描述符可查询，测试能读 SDDL/DACL 断言访问策略。
   ncalrpc endpoint 是 RPC 运行时内部对象，没有可查询的内核 SD。
   替代：授权全部收进进程内判定——安全回调只做认证级别粗过滤，端点粒度策略在
   `weasel_rpc_on_open` 按调用者 SID（`RpcImpersonateClient` + `TokenUser`）对照
   per-endpoint 白名单。基于 SDDL 字符串的内核 ACL 断言无法迁移，相关测试改写为
   行为断言（允许/拒绝），不再读 SD。

2. **`multi-endpoint-teardown`**（`common/src/ncalrpc.rs` `PipeListener::drop`、
   `common/rpcidl/weasel_rpc_server.c`）
   np 的「端点注销」是管道名内核对象的自然生命周期：listener 持有的实例句柄全部关闭，
   名字即释放，粒度天然是 per-listener（旧代码没有、也不需要显式注销逻辑）。
   RPC 侧 `RpcServerUseProtseqEp` 没有对应的「注销单个 endpoint」API，
   只有接口级 `RpcServerUnregisterIfEx`（连同该接口的全部 endpoint）。
   替代：`PipeListener::drop` 摘除 Rust 侧 acceptor 表项——该 endpoint 之后的
   `WsrOpen` 查不到 acceptor，一律拒绝；endpoint 本体随进程退出回收。
   对 weasel-rs 的实际拓扑（server 进程 control+input 两个 endpoint、其余进程各一个，
   且监听器与进程同生命周期）无行为影响。

3. **`no accept-backpressure`**（`common/src/ncalrpc.rs` `Acceptor`）
   np 可用「预创建实例数」做 accept 背压：不补建下一实例，客户端就吃
   ERROR_PIPE_BUSY，服务端因此能反压 accept 速度。
   ncalrpc 在 `RPC_IF_AUTOLISTEN` 下没有「暂停 accept」钩子——RPC 运行时总是先建
   连接实例再调 `WsrOpen`，接收端只能事后拒绝。
   现状：accept 通道保持无界（保证首帧不丢），不实现限流。

4. **`no ERROR_PIPE_BUSY`**（`common/src/rpc/client.rs` `connect_as_with_timeout`）
   ERROR_PIPE_BUSY(111) 是 np 特有错误码，np 客户端对它只能无脑重试。
   RPC 错误码族（winerror.h `RPC_S_*`）更细分，因此改为按语义分类：
   瞬时（1722 SERVER_UNAVAILABLE、1723 SERVER_TOO_BUSY、1726/1727 CALL_FAILED(_DNE)、
   1753 EPT_S_NOT_REGISTERED）退避重试；
   永久（5 ACCESS_DENIED、1717 UNKNOWN_IF——授权拒绝/接口不匹配）立即返回。

## 有意保留的差异

- **服务端身份**：ncalrpc 是本地协议序列，没有可验证的服务端主体，客户端因此不请求
  RPC 互认证（`RPC_C_QOS_CAPABILITIES_DEFAULT`；强制 `MUTUAL_AUTH` 会以
  `ERROR_INVALID_PARAMETER` 失败）。同用户的伪装服务端无法在 RPC 层区分，
  服务端真实身份仍由上层 owner-token 协议核验；`server_pid()` 来自 `WsrQueryServerPid`
  自报值，仅用于 broker 的所有权对照，属弱校验。
- **有界等待**：同步超时 API（`RpcMgmtSetComTimeout`/`RPC_C_OPT_CALL_TIMEOUT`）对
  ncalrpc 无效，`Receive` 的有界等待由服务端 1 s 切片轮询实现。
- **不使用 `[callback]`**：回调有 1 MiB 以下单次输出上限且非多线程安全，
  服务端推送一律走通知向 `context handle` 的 `Receive`。
