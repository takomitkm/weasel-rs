//! 旧 Named Pipe 接口的兼容别名：底层已全部由 `ncalrpc`（Windows RPC Runtime）实现。
//!
//! 本文件不再调用 `CreateNamedPipe` / `ConnectNamedPipe` / `GetNamedPipeClientProcessId`；
//! 所有端点均通过 `RpcServerUseProtseqEpW` + `RpcServerRegisterIfEx` 注册，
//! 详见 `crate::ncalrpc` 与 `common/rpcidl/weasel_rpc_shim.c` 中的微软文档索引。

pub use crate::ncalrpc::{PipeListener, RpcStream as RpcPipe};

/// 原 `PipeAccess` 的两类 ACL 策略在 ncalrpc 下对应安全回调的 SID 白名单：
/// `Input` 允许 AppContainer / 低完整性宿主，`Logon` 仅当前登录用户。
#[derive(Clone, Copy, Debug)]
pub enum PipeAccess {
    Input,
    Logon,
}

/// 返回客户端可执行文件名（用于 per-app 配置，非认证）。
pub fn client_executable(pipe: &RpcPipe) -> Option<String> {
    pipe.client_executable()
}
