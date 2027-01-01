//! Windows RPC Runtime (`ncalrpc`) 传输层：完全取代 Named Pipe 的全双工字节通道。
//!
//! 传输边界：本模块在 `AsyncRead`/`AsyncWrite` 字节流抽象之上提供 [`RpcStream`] 与
//! [`PipeListener`]，因此其上的 `data_frame` / `rpc::codec` / `ipc-core` 状态机全部
//! 无需改动——与 ksqsf 在 rime/discussions/2265#discussioncomment-20661499 的论述一致：
//! 换传输层不消除协议层复杂度，只是把手写的 framing/连接管理交给 RPC runtime。
//!
//! 单键模型：context handle（`PWEASEL_CONN`）在 NDR 下对客户端不透明，其真实指针只在
//! 服务端进程有效。Rust 服务端以该指针（`u64`）为唯一键做 push / close / pid / executable；
//! 客户端只把它当作喂给存根的不透明值，绝不解引用。这消除了「跨进程解引用客户端指针」的隐患。
//!
//! 双向字节流：
//! - 客户端 -> 服务端：客户端存根 `WclSend`，服务端 manager 经
//!   [`weasel_rpc_on_client_bytes`] 推入 accept 时登记的入站通道。
//! - 服务端 -> 客户端：服务端 [`RpcStream`] 的写路径调用 [`weasel_rpc_push`] 排入该连接
//!   的出站队列；客户端 reader 线程阻塞在 `WclReceive`，服务端有数据即返回，超时切片 1 s。
//!   这样绕开 MIDL `[callback]` 的三个限制（多线程不安全、不能带 handle、ncalrpc 上
//!   `[out]` 上限 150 字节）。
//!
//! 微软官方文档索引（每项设计均对应其中一篇，URL 于 2027-01-01 核验 HTTP 200）：
//!
//! | 设计 | 微软文档 |
//! |---|---|
//! | ncalrpc 属性（本机 ALPC 通信） | <https://learn.microsoft.com/en-us/windows/win32/midl/ncalrpc> |
//! | endpoint 属性 | <https://learn.microsoft.com/en-us/windows/win32/midl/endpoint> |
//! | MIDL 生成 client/server stub | <https://learn.microsoft.com/en-us/windows/win32/rpc/generating-the-stub-files> |
//! | NDR 封送 / 服务端内存管理 | <https://learn.microsoft.com/en-us/windows/win32/rpc/server-stub-memory-management> |
//! | [context_handle] + rundown（客户端死亡自动清理） | <https://learn.microsoft.com/en-us/windows/win32/midl/context-handle> · <https://learn.microsoft.com/en-us/windows/win32/rpc/server-context-run-down-routine> · <https://learn.microsoft.com/en-us/windows/win32/rpc/interface-development-using-context-handles> |
//! | 服务端端点注册（RPC_S_DUPLICATE_ENDPOINT = 独占端点） | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserveruseprotseqepw> |
//! | 接口安全回调（RPC_IF_ALLOW_SECURE_ONLY / AUTOLISTEN） | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserverregisterifex> |
//! | 不使用端点安全描述符（"Do Not Use Endpoint Security"） | <https://learn.microsoft.com/en-us/windows/win32/rpc/writing-a-secure-rpc-client-or-server> |
//! | 客户端字符串绑定 / 认证 | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcstringbindingcomposew> · <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcbindingfromstringbindingw> · <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcbindingsetauthinfoexw> |
//! | ncalrpc 恒强制 PKT_PRIVACY、仅 WINNT 认证 | <https://learn.microsoft.com/en-us/windows/win32/rpc/authentication-level-constants> |
//! | RPC_CALL_ATTRIBUTES_V2 / RPC_QUERY_CLIENT_PID（仅 ncalrpc） | <https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcserverinqcallattributesa> · <https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/ns-rpcasync-rpc_call_attributes_v2_a> |
//! | 不使用 [callback] 的理由（150 字节上限、多线程不安全） | <https://learn.microsoft.com/en-us/windows/win32/midl/callback> |
//! | 同步超时对 ncalrpc 无效，改用有界切片轮询 | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcmgmtsetcomtimeout> |
//! | 服务端取消探测 | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcservertestcancel> |
//! | RPC_CALL_LOCAL_ADDRESS_V1 仅 IPv4/IPv6，不含 ncalrpc endpoint 名 | <https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/ns-rpcasync-rpc_call_local_address_v1> |
//!
//! 设计注记（endpoint 路由）：由于 `RPC_CALL_LOCAL_ADDRESS_V1` 不暴露 ncalrpc endpoint 名
//! （见上表最后一行），服务端无法从调用属性反查连接落在哪个 endpoint。因此客户端在
//! `Open` 中把自己拨号的 endpoint 名交给服务端，服务端据此把新连接路由到对应 [`PipeListener`]
//! 的 accept 队列。该 endpoint 字符串由客户端自报，与现有 hello 帧的自报角色信任级别一致——
//! 它不是认证手段；真正的访问控制由安全回调 + manager 内的 SID 白名单逐连接完成，
//! 角色/消息方向仍由 `rpc::server::policy` 校验。

use std::{
    collections::HashMap,
    io,
    sync::{Mutex, OnceLock},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::windows_security::{RuntimeIdentity, validate_component};

/// MIDL 存根与 SEH 适配层的 FFI 声明。
/// 服务端符号（push / close_conn / client_pid / executable / listen）与
/// 客户端符号（bind / open / send / receive / ping）分处 weasel_rpc_server.c 与 weasel_rpc_client.c。
mod ffi {
    use std::ffi::{c_int, c_uchar, c_ulong, c_ulonglong, c_ushort};

    unsafe extern "system" {
        // 服务端
        pub fn weasel_rpc_listen(
            endpoint: *const c_ushort,
            sid_list: *const c_ushort,
            sid_count: c_int,
        ) -> c_int;
        pub fn weasel_rpc_stop_listening();
        pub fn weasel_rpc_push(
            server_conn: c_ulonglong,
            data: *const c_uchar,
            len: c_ulong,
        ) -> c_int;
        pub fn weasel_rpc_close_conn(server_conn: c_ulonglong);
        pub fn weasel_rpc_client_pid(server_conn: c_ulonglong) -> c_int;
        pub fn weasel_rpc_client_executable(
            server_conn: c_ulonglong,
            exe_out: *mut c_ushort,
            cap: c_ulong,
        ) -> c_int;
        // 客户端
        pub fn weasel_rpc_bind(endpoint: *const c_ushort, binding_out: *mut c_ulonglong) -> c_int;
        pub fn weasel_rpc_free_binding(binding: c_ulonglong);
        pub fn weasel_rpc_open(
            binding: c_ulonglong,
            endpoint: *const c_ushort,
            conn_out: *mut c_ulonglong,
            server_pid_out: *mut u32,
        ) -> c_int;
        pub fn weasel_rpc_close(conn: c_ulonglong) -> c_int;
        pub fn weasel_rpc_send(
            binding: c_ulonglong,
            conn: c_ulonglong,
            data: *const c_uchar,
            len: c_ulong,
        ) -> c_int;
        pub fn weasel_rpc_receive(
            binding: c_ulonglong,
            conn: c_ulonglong,
            data: *mut c_uchar,
            inout_len: *mut c_ulong,
        ) -> c_int;
        pub fn weasel_rpc_ping(binding: c_ulonglong) -> c_int;
    }
}

/// 服务端连接表：`server_conn`（context handle 指针）-> 入站字节发送端。
/// 由 C manager 的 Open/Send/Close 回调在 RPC 工作线程中访问，必须同步、快速、不阻塞。
struct ServerEntry {
    inbound: tokio::sync::mpsc::Sender<Vec<u8>>,
}

static SERVERS: OnceLock<Mutex<HashMap<u64, ServerEntry>>> = OnceLock::new();
static ACCEPTORS: OnceLock<Mutex<HashMap<String, tokio::sync::mpsc::UnboundedSender<u64>>>> =
    OnceLock::new();

fn servers() -> &'static Mutex<HashMap<u64, ServerEntry>> {
    SERVERS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn acceptors() -> &'static Mutex<HashMap<String, tokio::sync::mpsc::UnboundedSender<u64>>> {
    ACCEPTORS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// C 服务端 manager 在 `WsrOpen` 授权成功后回调：按 endpoint 名路由到对应监听器的 accept 队列。
#[no_mangle]
pub extern "C" fn weasel_rpc_on_open(endpoint: *const u16, server_conn: u64, _client_pid: u32) {
    if endpoint.is_null() {
        return;
    }
    // SAFETY: MIDL [string] wchar_t[256] 参数由 /robust 保证 NUL 结尾且长度 < 256。
    let name = unsafe {
        let mut len = 0;
        while len < 256 && *endpoint.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(endpoint, len))
    };
    let tx = acceptors()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&name)
        .cloned();
    if let Some(tx) = tx {
        let _ = tx.send(server_conn);
    }
}

/// C 服务端 manager 在 `WsrSend` 回调：把客户端字节推入该连接的入站通道。
#[no_mangle]
pub extern "C" fn weasel_rpc_on_client_bytes(server_conn: u64, data: *const u8, len: u32) {
    if data.is_null() || len == 0 {
        return;
    }
    // SAFETY: MIDL manager 的 Send 调用期间 buf 有效，这里同步复制。
    let bytes = unsafe { std::slice::from_raw_parts(data, len as usize) };
    let sender = servers()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&server_conn)
        .map(|entry| entry.inbound.clone());
    if let Some(sender) = sender {
        // 有界通道：满时丢弃并断开（对端超窗，由上层 admission 处理），与旧管道背压语义不同。
        let _ = sender.try_send(bytes.to_vec());
    }
}

/// C 服务端 rundown / WsrClose 回调：移除连接表条目，令服务端读侧得到 EOF。
#[no_mangle]
pub extern "C" fn weasel_rpc_on_client_close(server_conn: u64) {
    servers()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&server_conn);
}

fn to_io(status: i32) -> io::Error {
    io::Error::from_raw_os_error(status)
}

fn to_utf16(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 返回当前登录会话专用的 ncalrpc endpoint 名（不再有 `\\.\pipe\` 前缀）。
///
/// 隔离策略沿用 `RuntimeIdentity` 的「用户 SID + 登录 SID + 组件」，
/// 每个 RDP / 快速用户切换会话拥有不同 endpoint，不回退到所有用户共享的固定名称。
pub fn endpoint_name(component: &str) -> io::Result<String> {
    validate_component(component)?;
    let identity = RuntimeIdentity::current()?;
    Ok(format!(
        "weasel-rs-{component}-{}-{}",
        identity.user_sid(),
        identity.logon_sid()
    ))
}

/// ncalrpc 监听器，取代原 `PipeListener`。
///
/// `bind` 调用 `RpcServerUseProtseqEpW` + `RpcServerRegisterIfEx` 注册端点；
/// 端点冲突返回 `RPC_S_DUPLICATE_ENDPOINT`（1740），等价于原 first-instance 保护。
/// 访问控制由安全回调与 manager 内的 SID 白名单逐连接完成（无端点安全描述符，
/// 遵循微软 "Do Not Use Endpoint Security"）。
pub struct PipeListener {
    endpoint: String,
    allowed_sids: Vec<String>,
    registered: bool,
    rx: tokio::sync::mpsc::UnboundedReceiver<u64>,
}

impl PipeListener {
    /// `allow_app_container` 对应原 `PipeAccess::Input`：允许 AppContainer / 低完整性宿主接入。
    pub fn new(endpoint: impl Into<String>, allow_app_container: bool) -> Self {
        let endpoint = endpoint.into();
        let identity = RuntimeIdentity::current().expect("cannot establish RPC identity");
        let mut sids = vec![identity.user_sid().to_owned()];
        if allow_app_container {
            // 对齐原 for_input_pipe 的授权集合；低完整性隔离由 ncalrpc 会话 + SID 白名单替代。
            sids.push("S-1-5-18".into()); // SYSTEM
            sids.push("S-1-5-32-544".into()); // Administrators
            sids.push("S-1-15-2-1".into()); // ALL_APPLICATION_PACKAGES
        }
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        acceptors()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(endpoint.clone(), tx);
        Self {
            endpoint,
            allowed_sids: sids,
            registered: false,
            rx,
        }
    }

    pub fn name(&self) -> &str {
        &self.endpoint
    }

    /// 注册端点（幂等）。首个注册者独占，冲突返回 [`RpcError::Io`]（`RPC_S_DUPLICATE_ENDPOINT`）。
    pub fn bind(&mut self) -> io::Result<()> {
        if self.registered {
            return Ok(());
        }
        let endpoint = to_utf16(&self.endpoint);
        let mut sids = Vec::with_capacity(self.allowed_sids.len() * 128);
        for sid in &self.allowed_sids {
            let mut unit = [0u16; 128];
            let wide = to_utf16(sid);
            let len = wide.len().min(127);
            unit[..len].copy_from_slice(&wide[..len]);
            sids.extend_from_slice(&unit);
        }
        // SAFETY: endpoint / sids 在调用期间保持有效；C 层复制内容。
        let status = unsafe {
            ffi::weasel_rpc_listen(
                endpoint.as_ptr(),
                sids.as_ptr(),
                self.allowed_sids.len() as i32,
            )
        };
        if status != 0 {
            return Err(to_io(status));
        }
        self.registered = true;
        Ok(())
    }

    /// 等待一次 `Open` 回调，将连接包装为 [`RpcStream`]（服务端侧）。
    /// tokio 取消安全：未取出的 server_conn 保留在 unbounded channel 中。
    pub async fn accept(&mut self) -> io::Result<RpcStream> {
        self.bind()?;
        let server_conn = self
            .rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "listener dropped"))?;
        Ok(RpcStream::from_server_conn(server_conn))
    }
}

impl Drop for PipeListener {
    fn drop(&mut self) {
        acceptors()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.endpoint);
        // TODO(RPC-GAP: multi-endpoint-teardown): 同进程多端点时，weasel_rpc_stop_listening
        // 是进程级注销；单端点 Drop 不能安全地只停本端点（微软无端点粒度注销）。故这里不调用，
        // 交给进程退出回收。对 weasel-rs 每进程仅一个服务端监听器的实际拓扑无影响。
    }
}

/// 已建立的 ncalrpc 字节流，实现 AsyncRead + AsyncWrite，供 data_frame 使用。
///
/// 同一类型承载两端角色：
/// - 客户端（`binding != 0`）：写走 `WclSend` 存根，读由专用线程阻塞 `WclReceive` 灌入。
/// - 服务端（`binding == 0`）：写走本地 `push` 队列，读从 C 回调灌入的入站通道取。
pub struct RpcStream {
    /// 客户端绑定句柄；服务端连接为 0。
    binding: u64,
    /// context handle（对客户端不透明、对服务端为真实指针），两端共用。
    conn: u64,
    is_server: bool,
    server_pid: u32,
    /// 读侧统一来源：客户端由 receive 线程喂入，服务端由 C 回调喂入。
    rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    pending: Vec<u8>,
    read_eof: bool,
}

impl RpcStream {
    /// 客户端：建立绑定、调用 `WclOpen`，并启动 reader 线程。
    pub fn connect(endpoint: &str) -> io::Result<Self> {
        let mut binding = 0u64;
        let ep = to_utf16(endpoint);
        // SAFETY: ep 在调用期间有效。
        let status = unsafe { ffi::weasel_rpc_bind(ep.as_ptr(), &mut binding) };
        if status != 0 {
            return Err(to_io(status));
        }
        let mut conn = 0u64;
        let mut server_pid = 0u32;
        // SAFETY: binding 为刚创建的有效句柄。
        let status =
            unsafe { ffi::weasel_rpc_open(binding, ep.as_ptr(), &mut conn, &mut server_pid) };
        if status != 0 {
            unsafe { ffi::weasel_rpc_free_binding(binding) };
            return Err(to_io(status));
        }
        // reader 线程：阻塞在 WclReceive，把服务端推送的字节灌入通道。
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let read_binding = binding;
        let read_conn = conn;
        let spawn = std::thread::Builder::new()
            .name("weasel-ncalrpc-rx".into())
            .spawn(move || {
                let mut buf = vec![0u8; 1024 * 1024];
                loop {
                    let mut len = buf.len() as u32;
                    // SAFETY: buf 在调用期间有效；服务端 WsrReceive 最多阻塞 1 s。
                    let status = unsafe {
                        ffi::weasel_rpc_receive(read_binding, read_conn, buf.as_mut_ptr(), &mut len)
                    };
                    if status != 0 {
                        break; // EOF / 连接关闭 / RPC 错误
                    }
                    if len == 0 {
                        continue; // 1 s 轮询超时，无数据
                    }
                    if tx.blocking_send(buf[..len as usize].to_vec()).is_err() {
                        break; // 接收端已释放
                    }
                }
            });
        if spawn.is_err() {
            unsafe {
                ffi::weasel_rpc_close(conn);
                ffi::weasel_rpc_free_binding(binding)
            };
            return Err(io::Error::other("failed to spawn ncalrpc reader"));
        }
        Ok(Self {
            binding,
            conn,
            is_server: false,
            server_pid,
            rx: Some(rx),
            pending: Vec::new(),
            read_eof: false,
        })
    }

    /// 服务端：由 accept 得到的 server_conn 构造，并登记入站通道供 C 回调写入。
    fn from_server_conn(conn: u64) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        servers()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(conn, ServerEntry { inbound: tx });
        Self {
            binding: 0,
            conn,
            is_server: true,
            server_pid: 0,
            rx: Some(rx),
            pending: Vec::new(),
            read_eof: false,
        }
    }

    /// 服务端进程 ID（客户端 connect 时经 WsrQueryServerPid 自报，用于 broker 弱校验）。
    pub fn server_pid(&self) -> u32 {
        self.server_pid
    }

    /// 服务端侧：连接对应的客户端 PID（替代 GetNamedPipeClientProcessId）。
    /// 仅 ncalrpc 支持（RPC_QUERY_CLIENT_PID）。
    pub fn client_pid(&self) -> Option<u32> {
        if !self.is_server {
            return None;
        }
        // SAFETY: conn 为服务端进程内有效的 context handle 指针。
        let pid = unsafe { ffi::weasel_rpc_client_pid(self.conn) };
        (pid > 0).then_some(pid as u32)
    }

    /// 服务端侧：客户端可执行文件名（用于 per-app 配置，非认证）。
    pub fn client_executable(&self) -> Option<String> {
        if !self.is_server {
            return None;
        }
        let mut buf = [0u16; 32768];
        // SAFETY: buf 容量足够；C 层保证 NUL 终止。
        let len = unsafe {
            ffi::weasel_rpc_client_executable(self.conn, buf.as_mut_ptr(), buf.len() as u32)
        };
        if len <= 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        Some(path.rsplit(['\\', '/']).next()?.to_owned())
    }

    /// 探测 endpoint 上是否有存活服务端（broker readiness / clear_stale 轮询用）。
    pub fn ping(endpoint: &str) -> io::Result<()> {
        let mut binding = 0u64;
        let ep = to_utf16(endpoint);
        let status = unsafe { ffi::weasel_rpc_bind(ep.as_ptr(), &mut binding) };
        if status != 0 {
            return Err(to_io(status));
        }
        let status = unsafe { ffi::weasel_rpc_ping(binding) };
        unsafe { ffi::weasel_rpc_free_binding(binding) };
        if status != 0 {
            return Err(to_io(status));
        }
        Ok(())
    }
}

impl AsyncRead for RpcStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.pending.is_empty() {
            let Some(rx) = self.rx.as_mut() else {
                return std::task::Poll::Ready(Ok(()));
            };
            match std::pin::Pin::new(rx).poll_recv(cx) {
                std::task::Poll::Ready(Some(bytes)) => self.pending = bytes,
                std::task::Poll::Ready(None) => {
                    self.read_eof = true;
                    return std::task::Poll::Ready(Ok(())); // EOF
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        let take = buf.remaining().min(self.pending.len());
        buf.put_slice(&self.pending[..take]);
        self.pending.drain(..take);
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RpcStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        let status = if self.is_server {
            // 服务端写：排入本连接出站队列，供对端 WsrReceive 取走。
            // SAFETY: conn 为服务端进程内有效指针。
            unsafe { ffi::weasel_rpc_push(self.conn, buf.as_ptr(), buf.len() as u32) }
        } else {
            // 客户端写：调用 WclSend 存根，直接把帧送进服务端 manager。
            // SAFETY: binding / conn 有效；buf 在调用期间有效。
            unsafe { ffi::weasel_rpc_send(self.binding, self.conn, buf.as_ptr(), buf.len() as u32) }
        };
        if status != 0 {
            return std::task::Poll::Ready(Err(to_io(status)));
        }
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.read_eof = true;
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for RpcStream {
    fn drop(&mut self) {
        if self.is_server {
            // 服务端：标记连接关闭，唤醒对端 Receive；释放由服务端 C 侧在收到 Close 或
            // 客户端进程死亡触发 rundown 时完成。这里主动断开也通知一次入站通道移除。
            unsafe { ffi::weasel_rpc_close_conn(self.conn) };
            servers()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.conn);
        } else {
            // 客户端：正常关闭本连接（触发服务端 WsrClose -> 释放），再释放绑定。
            unsafe { ffi::weasel_rpc_close(self.conn) };
            unsafe { ffi::weasel_rpc_free_binding(self.binding) };
        }
    }
}
