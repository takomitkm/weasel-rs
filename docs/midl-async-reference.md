# MIDL 异步（[async]）权威参照 —— 逐字取自 Microsoft 官方文档

目的：为 weasel-rs 的 ncalrpc 全双工方案 A（`[async] WclReceive`）固定语法参照，
避免反复猜 ACF 语法。以下为原文摘录，非推断。

## 来源
- Declaring Asynchronous Functions
  https://learn.microsoft.com/en-us/windows/win32/rpc/declaring-asynchronous-functions
- Making the Asynchronous Call
  https://learn.microsoft.com/en-us/windows/win32/rpc/making-the-asynchronous-call
- RPC_ASYNC_STATE (rpcasync.h)
  https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/ns-rpcasync-rpc_async_state

## IDL：异步函数用普通声明，无需特殊改动
原文："The use of asynchronous RPC functions does not require any special alterations
to your IDL file."
```
[
    uuid (7f6c4340-eb67-11d1-b9d7-00c04fad9a3b),
    version(1.0),
    pointer_default(unique)
]
interface AsyncRPC
{
    void NonAsyncFunc(handle_t hBinding,
                      [in, string] unsigned char * pszMessage);

    void AsyncFunc(handle_t hBinding,
                   [in] unsigned long nAsychDelay);

    void Shutdown(handle_t hBinding);
}
```

## ACF：只在 ACF 里对异步函数加 [async]，空括号
原文："Apply the [async] attribute to each asynchronous function name, as shown:"
```
interface AsyncRPC
{
    [async] AsyncFunc();
}
```
要点（对照本机 MIDL 8.01 报错）：
- ACF **不写** [uuid]/[version]（那是 IDL 的）。
- 用 **空括号** `AsyncFunc()`。
- `}` 之后 **不加分号**。
- 原文："When you apply the [async] attribute in the ACF file, the MIDL compiler
  automatically generates an additional asynchronous handle parameter in the stub code."
  → 生成的客户端存根首参变为 `RPC_ASYNC_STATE*`。

## 异步调用序列（Making the Asynchronous Call 原文片段）
```
RPC_ASYNC_STATE Async;
status = RpcAsyncInitializeHandle(&Async, sizeof(RPC_ASYNC_STATE));
Async.NotificationType = RpcNotificationTypeEvent;
Async.u.hEvent = CreateEvent(NULL, FALSE, FALSE, NULL);
RpcTryExcept { AsyncFunc(&Async, AsyncRPC_ClientIfHandle, nAsychDelay); } RpcEndExcept
```
> 原文明确："your client program can execute synchronous remote procedure calls while
> an asynchronous procedure call is still pending." —— 支撑"单 binding 上异步收 + 同步发"。

## RPC_ASYNC_STATE 结构（rpcasync.h）
```
typedef struct _RPC_ASYNC_STATE {
  unsigned int    Size;
  unsigned long   Signature;
  long            Lock;
  unsigned long   Flags;
  void           *StubInfo;
  void           *UserInfo;
  void           *RuntimeInfo;
  RPC_ASYNC_EVENT Event;
  RPC_NOTIFICATION_TYPES NotificationType;   // RpcNotificationTypeEvent 等
  RPC_ASYNC_NOTIFICATION_INFO u;             // u.hEvent / .APC / .IOC / .HWND
  LONG_PTR        Reserved[4];
} RPC_ASYNC_STATE, *PRPC_ASYNC_STATE;
```
完成回收：`RpcAsyncCompleteCall(&Async, &reply)`；取消：`RpcAsyncCancelCall(&Async, TRUE)`。

## 待办（本文件只固定“手册”，不含结论）
- 本机无 MSVC/MIDL，MIDL **版本号与原始 stderr 只能在最小 CI 里取得**。
- 下一步：最小 IDL+ACF 复现（照上例），记录完整命令 + MIDL 版本 + stderr；
  再对真实 `WclReceive` 仅加 `[async]`、不改参数。
- 特别核对：真实 WclReceive 第一个 [in] 已是 `handle_t hBinding`，
  context handle 是其后参数；不臆造加/去 handle_t。
- 错误分类：MIDL2025→语法/ACF 加载；MIDL2357→binding handle 解析；其余→单独评估
  context_handle/out/size_is 兼容性。
- 最小复现 + 真实签名编译验证结束即停止，交原始输出 + 结论，等架构决策。
