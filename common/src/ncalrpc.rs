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
        // 服务端：参数是 conn id 令牌（weasel_rpc_server.c 的 id 表），非裸指针。
        pub fn weasel_rpc_listen(endpoint: *const c_ushort) -> c_int;
        pub fn weasel_rpc_stop_listening();
        pub fn weasel_rpc_push(conn_id: c_ulonglong, data: *const c_uchar, len: c_ulong) -> c_int;
        pub fn weasel_rpc_close_conn(conn_id: c_ulonglong);
        pub fn weasel_rpc_client_pid(conn_id: c_ulonglong) -> c_int;
        pub fn weasel_rpc_client_executable(
            conn_id: c_ulonglong,
            exe_out: *mut c_ushort,
            cap: c_ulong,
        ) -> c_int;
        // 客户端
        pub fn weasel_rpc_bind(endpoint: *const c_ushort, binding_out: *mut c_ulonglong) -> c_int;
        pub fn weasel_rpc_free_binding(binding: c_ulonglong);
        pub fn weasel_rpc_open(
            binding: c_ulonglong,
            endpoint: *const c_ushort,
            conn_data_out: *mut c_ulonglong,
            conn_notify_out: *mut c_ulonglong,
            server_pid_out: *mut u32,
            open_status_out: *mut c_ulong,
        ) -> c_int;
        /// 关闭一个 context handle（每条连接对 data / notify 各调用一次）。
        pub fn weasel_rpc_close(binding: c_ulonglong, conn: c_ulonglong) -> c_int;
        pub fn weasel_rpc_send(
            binding: c_ulonglong,
            conn_data: c_ulonglong,
            data: *const c_uchar,
            len: c_ulong,
        ) -> c_int;
        // 异步 Receive（[async] WclReceive）：begin 发起，event 取事件句柄，
        // wait 完成并回收 [out]，cancel 取消并释放。buf/inout_len/eof_out 需在
        // begin..wait 期间由调用方持有。
        pub fn weasel_rpc_receive_begin(
            binding: c_ulonglong,
            conn_notify: c_ulonglong,
            data: *mut c_uchar,
            inout_len: *mut c_ulong,
            eof_out: *mut c_ulong,
            state_out: *mut c_ulonglong,
        ) -> c_int;
        pub fn weasel_rpc_receive_event(state: c_ulonglong) -> c_ulonglong;
        pub fn weasel_rpc_receive_wait(state: c_ulonglong) -> c_int;
        pub fn weasel_rpc_receive_cancel(state: c_ulonglong);
        pub fn weasel_rpc_ping(binding: c_ulonglong) -> c_int;
        // 事件/等待（连接线程双等待留在 C，Rust 不引 windows crate）。
        pub fn weasel_rpc_event_new(manual_reset: c_int) -> c_ulonglong;
        pub fn weasel_rpc_event_set(handle: c_ulonglong);
        pub fn weasel_rpc_event_reset(handle: c_ulonglong);
        pub fn weasel_rpc_event_close(handle: c_ulonglong);
        pub fn weasel_rpc_wait(
            handles: *const c_ulonglong,
            count: c_int,
            wait_all: c_int,
            ms: c_ulong,
        ) -> c_int;
    }
}

/// 服务端连接表：`server_conn`（context handle 指针）-> 入站字节发送端。
/// 由 C manager 的 Open/Send/Close 回调在 RPC 工作线程中访问，必须同步、快速、不阻塞。
struct ServerEntry {
    inbound: tokio::sync::mpsc::Sender<Vec<u8>>,
}

static SERVERS: OnceLock<Mutex<HashMap<u64, ServerEntry>>> = OnceLock::new();

/// 每个 endpoint 的 accept 队列 + per-endpoint SID 白名单（大小写不敏感）。
/// 队列元素是 (server_conn, 已登记的入站接收端)：入站在授权成功的那一刻就绑定，
/// 避免 accept 尚未取走连接时到达的首帧被丢弃。
///
/// TODO(RPC-GAP: no accept-backpressure): np 可用「预创建实例数」控制 accept 背压——
/// 不再补建实例，客户端就吃 ERROR_PIPE_BUSY。ncalrpc 在 RPC_IF_AUTOLISTEN 下没有
/// 对应钩子：RPC 运行时总是先建连接实例再调 WsrOpen，接收端只能事后拒绝，
/// 无法「暂停 accept」。这里 accept 通道保持无界（不丢首帧），暂不实现限流。
struct Acceptor {
    tx: tokio::sync::mpsc::UnboundedSender<(u64, tokio::sync::mpsc::Receiver<Vec<u8>>)>,
    allowed_sids: Vec<String>,
}

type AcceptorMap = Mutex<HashMap<String, Acceptor>>;
static ACCEPTORS: OnceLock<AcceptorMap> = OnceLock::new();

fn servers() -> &'static Mutex<HashMap<u64, ServerEntry>> {
    SERVERS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn acceptors() -> &'static AcceptorMap {
    ACCEPTORS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// C 服务端 manager 在 `WsrOpen` 采集完调用方身份后回调：
/// 按 endpoint 名路由到对应 [`PipeListener`] 的 accept 队列，并执行该端点的 SID 白名单。
/// 返回 1 = 允许并已登记（conn_id -> 入站通道，并推入 accept 队列）；
/// 返回 0 = 拒绝（endpoint 未监听 / SID 不在白名单），C 侧经 [out] status 回传拒绝码并释放。
///
/// 这是真正的 per-endpoint 授权点：安全回调只做认证级别粗过滤，
/// 不承载端点粒度策略（见 weasel_rpc_server.c 顶部注释）。
#[unsafe(no_mangle)]
pub extern "C" fn weasel_rpc_on_open(
    endpoint: *const u16,
    conn_id: u64,
    _client_pid: u32,
    caller_sid: *const u16,
) -> i32 {
    if endpoint.is_null() || caller_sid.is_null() {
        return 0;
    }
    // SAFETY: MIDL [string] wchar_t[256] 参数由 /robust 保证 NUL 结尾且长度 < 256。
    let name = unsafe { read_utf16_bounded(endpoint, 256) };
    // SAFETY: 规范 SID 串（S-1-5-…），长度远小于 128。
    let sid = unsafe { read_utf16_bounded(caller_sid, 128) };
    let mut map = acceptors().lock().unwrap_or_else(|p| p.into_inner());
    let Some(acceptor) = map.get_mut(&name) else {
        // 诊断（否则客户端只看到一个笼统的 ACCESS_DENIED/5）：端点没有对应监听器。
        eprintln!("[weasel-rpc] deny(on_open): no listener for endpoint {name:?}");
        return 0;
    };
    if !acceptor
        .allowed_sids
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&sid))
    {
        eprintln!(
            "[weasel-rpc] deny(on_open): caller sid {sid:?} not in allowlist {:?}",
            acceptor.allowed_sids
        );
        return 0;
    }
    // 授权通过：立刻登记入站通道，再交给 accept()。
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(64);
    servers().lock().unwrap_or_else(|p| p.into_inner()).insert(
        conn_id,
        ServerEntry {
            inbound: inbound_tx,
        },
    );
    if acceptor.tx.send((conn_id, inbound_rx)).is_err() {
        servers()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&conn_id);
        return 0;
    }
    1
}

/// 读取至多 cap 个 UTF-16 code unit 的 NUL 结尾串（找不到 NUL 时截断到 cap）。
/// # Safety
/// `ptr` 必须指向至少 cap 个可读 u16 或一个 NUL 结尾且长度 < cap 的 UTF-16 串。
unsafe fn read_utf16_bounded(ptr: *const u16, cap: usize) -> String {
    let mut len = 0;
    while len < cap && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// C 服务端 manager 在 `WsrSend` 回调：把客户端字节推入该连接的入站通道。
#[unsafe(no_mangle)]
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
    let Some(sender) = sender else {
        return; // 连接已被移除；丢弃（对端已视为断开）
    };
    match sender.try_send(bytes.to_vec()) {
        Ok(()) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            // 入站窗口溢出：诚实客户端受 ipc-core 的 WINDOW 限流，正常不会到这里。
            // 溢出意味着对端违约。旧 Named Pipe 在此处有写背压；RPC 回调线程不能长期阻塞
            // （会耗尽 RPC 工作线程池）。因此关闭连接：客户端 reader 得到 EOF，由
            // ipc-core 的有界重连/自愈恢复。绝不静默丢帧——那会造成消息序列缺口。
            unsafe { ffi::weasel_rpc_close_conn(server_conn) };
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            // 接收端已释放（服务端主动 Drop 该 RpcStream）；关闭连接让对端 reader 收敛。
            unsafe { ffi::weasel_rpc_close_conn(server_conn) };
        }
    }
}

/// C 服务端 rundown / WsrClose 回调：移除连接表条目，令服务端读侧得到 EOF。
#[unsafe(no_mangle)]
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
    registered: std::sync::atomic::AtomicBool,
    rx: std::sync::Arc<
        tokio::sync::Mutex<
            Option<
                tokio::sync::mpsc::UnboundedReceiver<(u64, tokio::sync::mpsc::Receiver<Vec<u8>>)>,
            >,
        >,
    >,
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
            .insert(
                endpoint.clone(),
                Acceptor {
                    tx,
                    allowed_sids: sids,
                },
            );
        Self {
            endpoint,
            registered: std::sync::atomic::AtomicBool::new(false),
            rx: std::sync::Arc::new(tokio::sync::Mutex::new(Some(rx))),
        }
    }

    pub fn name(&self) -> &str {
        &self.endpoint
    }

    /// 注册端点（幂等）。首个注册者独占，冲突返回 [`RpcError::Io`]（`RPC_S_DUPLICATE_ENDPOINT`）。
    /// 采用内部可变状态，允许 `accept(&self)` 与并发等待者共用同一监听器（生产端点常以
    /// `Arc<RpcServer>` 共享，与既有 Named Pipe 版行为一致）。
    pub fn bind(&self) -> io::Result<()> {
        if self
            .registered
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return Ok(());
        }
        let endpoint = to_utf16(&self.endpoint);
        // SAFETY: endpoint 在调用期间保持有效；C 层复制内容。SID 白名单由 Rust 侧
        // weasel_rpc_on_open 逐连接判定（per-endpoint），不经 C 传递。
        let status = unsafe { ffi::weasel_rpc_listen(endpoint.as_ptr()) };
        if status != 0 {
            self.registered
                .store(false, std::sync::atomic::Ordering::Release);
            return Err(to_io(status));
        }
        Ok(())
    }

    /// 等待一次 `Open` 回调，将连接包装为 [`RpcStream`]（服务端侧）。
    /// tokio 取消安全：未取出的 server_conn 保留在 unbounded channel 中。
    /// 并发调用经 Mutex 串行消费同一 accept 队列（与旧实例锁语义一致）。
    pub async fn accept(&self) -> io::Result<RpcStream> {
        self.bind()?;
        let (server_conn, inbound) = {
            let mut rx = self.rx.lock().await;
            let receiver = rx
                .as_mut()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "listener dropped"))?;
            receiver
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "listener dropped"))?
        };
        Ok(RpcStream::from_server_conn(server_conn, inbound))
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
/// - 客户端：`conn_data` 承载 Send/Close，`conn_notify`+`binding` 由 reader 线程持有并最终关闭。
/// - 服务端：`conn_id` 是可验证令牌（非裸指针），写走本地 push，读从 C 回调灌入的入站通道取。
pub struct RpcStream {
    is_server: bool,
    /// 客户端 RPC 绑定句柄（每个 context-handle 过程都要显式传它）；服务端为 0。
    binding: u64,
    /// 客户端 reader 线程专用绑定（同端点二次 bind，binding 非线程安全）；服务端为 0。
    reader_binding: u64,
    /// 客户端数据向 context handle（Send/Close）；服务端为 0。
    conn_data: u64,
    /// 客户端通知向 context handle（Receive/Close），由 Drop 统一关闭；服务端为 0。
    conn_notify: u64,
    /// 服务端 conn 令牌（push/close_conn/client_pid/executable 用）；客户端为 0。
    conn_id: u64,
    /// 客户端 reader 线程句柄；服务端为 None。线程负责关闭 conn_notify 与释放绑定。
    reader: Option<std::thread::JoinHandle<()>>,
    /// 客户端关闭信号：置位后 reader 在 ≤1 s 内退出并清理 conn_notify + binding。
    close_signal: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    server_pid: u32,
    rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    pending: Vec<u8>,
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
        let mut conn_data = 0u64;
        let mut conn_notify = 0u64;
        let mut server_pid = 0u32;
        let mut open_status = 0u32;
        // SAFETY: binding 为刚创建的有效句柄。
        let status = unsafe {
            ffi::weasel_rpc_open(
                binding,
                ep.as_ptr(),
                &mut conn_data,
                &mut conn_notify,
                &mut server_pid,
                &mut open_status,
            )
        };
        if status != 0 {
            unsafe { ffi::weasel_rpc_free_binding(binding) };
            return Err(to_io(status));
        }
        if open_status != 0 {
            // 服务端授权拒绝：未分配句柄，仅需释放绑定。
            unsafe { ffi::weasel_rpc_free_binding(binding) };
            return Err(to_io(open_status as i32));
        }
        // reader 线程与 writer 线程并发用同一 binding 会得到 RPC_X_SS_IN_NULL_CONTEXT
        // (1775)——RPC binding 句柄非线程安全。给 reader 单独建一条到同端点的绑定
        // （context handle 是进程/服务端作用域的，可用另一条同端点绑定收发）。
        let mut reader_binding = 0u64;
        // SAFETY: ep 在调用期间有效。
        let dup_status = unsafe { ffi::weasel_rpc_bind(ep.as_ptr(), &mut reader_binding) };
        if dup_status != 0 || reader_binding == 0 {
            unsafe { ffi::weasel_rpc_close(binding, conn_data) };
            unsafe { ffi::weasel_rpc_close(binding, conn_notify) };
            unsafe { ffi::weasel_rpc_free_binding(binding) };
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "reader binding creation failed",
            ));
        }
        // reader 线程：阻塞在 WclReceive（服务端最多 1 s 切片），灌入通道。
        // 不再在 reader 里关闭句柄/释放绑定——那会与 Drop 的关闭竞争；统一由 Drop 收尾，
        // 保证 binding 存活到所有 send/close 完成。
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let close_signal = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader_flag = close_signal.clone();
        let spawn = std::thread::Builder::new()
            .name("weasel-ncalrpc-rx".into())
            .spawn(move || {
                let mut buf = vec![0u8; 1024 * 1024];
                loop {
                    if reader_flag.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let mut len = buf.len() as u32;
                    let mut eof = 0u32;
                    // SAFETY: buf 在调用期间有效；reader_binding 由 Drop 在 join 后释放。
                    let status = unsafe {
                        ffi::weasel_rpc_receive(
                            reader_binding,
                            conn_notify,
                            buf.as_mut_ptr(),
                            &mut len,
                            &mut eof,
                        )
                    };
                    if status != 0 || eof != 0 {
                        break; // 传输失败 / 连接结束
                    }
                    if len == 0 {
                        continue; // 1 s 轮询超时，无数据
                    }
                    if tx.blocking_send(buf[..len as usize].to_vec()).is_err() {
                        break; // 接收端已释放
                    }
                }
            });
        match spawn {
            Ok(handle) => Ok(Self {
                is_server: false,
                binding,
                reader_binding,
                conn_data,
                conn_notify,
                conn_id: 0,
                reader: Some(handle),
                close_signal: Some(close_signal),
                server_pid,
                rx: Some(rx),
                pending: Vec::new(),
            }),
            Err(error) => {
                // 线程起不来：主线程负责关闭全部句柄与两份绑定。
                unsafe { ffi::weasel_rpc_close(binding, conn_data) };
                unsafe { ffi::weasel_rpc_close(binding, conn_notify) };
                unsafe { ffi::weasel_rpc_free_binding(reader_binding) };
                unsafe { ffi::weasel_rpc_free_binding(binding) };
                Err(io::Error::new(
                    error.kind(),
                    "failed to spawn ncalrpc reader",
                ))
            }
        }
    }

    /// 服务端：由 accept 得到的 conn_id + 入站接收端构造。
    /// 入站通道已在 weasel_rpc_on_open 授权时登记进 SERVERS，这里只取用其接收端，
    /// 不得再次 insert（会覆盖授权时登记的发送端，导致首帧丢失）。
    fn from_server_conn(conn_id: u64, inbound: tokio::sync::mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            is_server: true,
            binding: 0,
            reader_binding: 0,
            conn_data: 0,
            conn_notify: 0,
            conn_id,
            reader: None,
            close_signal: None,
            server_pid: 0,
            rx: Some(inbound),
            pending: Vec::new(),
        }
    }

    /// 主动断开连接（对齐旧 NamedPipeServer::disconnect 的语义，供测试与主动回收使用）。
    /// 服务端：标记关闭并唤醒对端 Receive，客户端 reader 得到 EOF；客户端侧为无操作
    /// （客户端正常关闭走 Drop）。
    pub fn disconnect(&self) -> io::Result<()> {
        if self.is_server {
            unsafe { ffi::weasel_rpc_close_conn(self.conn_id) };
        }
        Ok(())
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
        // SAFETY: conn_id 为经表校验的令牌。
        let pid = unsafe { ffi::weasel_rpc_client_pid(self.conn_id) };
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
            ffi::weasel_rpc_client_executable(self.conn_id, buf.as_mut_ptr(), buf.len() as u32)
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
            // SAFETY: conn_id 为经表校验的令牌。
            unsafe { ffi::weasel_rpc_push(self.conn_id, buf.as_ptr(), buf.len() as u32) }
        } else {
            // 客户端写：调用 WclSend 存根（数据向句柄），把帧送进服务端 manager。
            // SAFETY: conn_data/binding 有效；buf 在调用期间有效。
            unsafe {
                ffi::weasel_rpc_send(self.binding, self.conn_data, buf.as_ptr(), buf.len() as u32)
            }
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
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for RpcStream {
    fn drop(&mut self) {
        if self.is_server {
            // 服务端：标记连接关闭并唤醒对端 Receive；conn 内存释放归 C 侧引用计数
            // （客户端 WsrClose 或断连 rundown）。这里同时移除入站表项。
            unsafe { ffi::weasel_rpc_close_conn(self.conn_id) };
            servers()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.conn_id);
        } else {
            // 客户端：先置关闭信号让 reader 退出，再关闭两个句柄、最后释放绑定。
            // binding 必须存活到 reader 完全退出（其 receive 用它），故 close(data) 后先 join。
            if let Some(flag) = &self.close_signal {
                flag.store(true, std::sync::atomic::Ordering::Release);
            }
            unsafe { ffi::weasel_rpc_close(self.binding, self.conn_data) };
            // 有界等待 reader 退出（≤ 一个 1 s 轮询切片 + 收尾）。不强杀线程。
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
            // reader 已停，安全关闭通知向句柄（它用 reader_binding 收发）并释放两份绑定。
            unsafe { ffi::weasel_rpc_close(self.reader_binding, self.conn_notify) };
            unsafe { ffi::weasel_rpc_free_binding(self.reader_binding) };
            unsafe { ffi::weasel_rpc_free_binding(self.binding) };
        }
    }
}
