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
        // 同步 Receive（阻塞在服务端 ≤ WEASEL_RPC_POLL_MS 切片）；由连接线程调用。
        pub fn weasel_rpc_receive(
            binding: c_ulonglong,
            conn_notify: c_ulonglong,
            data: *mut c_uchar,
            inout_len: *mut c_ulong,
            eof_out: *mut c_ulong,
        ) -> c_int;
        pub fn weasel_rpc_ping(binding: c_ulonglong) -> c_int;
        /// QPC 读数 / 频率（基准计时与追踪用；同机跨进程可比较）。
        pub fn weasel_rpc_qpc() -> c_ulonglong;
        pub fn weasel_rpc_qpc_freq() -> c_ulonglong;
    }
}

/// 基准追踪标记：env `WEASEL_RPC_TRACE` 非空且非 "0" 时把 `TRACE <tag> <qpc>` 打到 stderr。
/// 与 C 侧 `weasel_trace_mark` 同格式；bench/trace_rtt.py 把两端输出按 QPC 排序拼时间线。
/// 未启用时只做一次缓存的 env 检查（`OnceLock<bool>`）。
pub(crate) fn trace_mark(tag: &str) {
    static ON: OnceLock<bool> = OnceLock::new();
    if !*ON.get_or_init(|| {
        std::env::var("WEASEL_RPC_TRACE")
            .map(|value| !value.is_empty() && value != "0")
            .unwrap_or(false)
    }) {
        return;
    }
    // SAFETY: 无参数纯查询。
    let qpc = unsafe { ffi::weasel_rpc_qpc() };
    eprintln!("TRACE {tag} {qpc}");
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
    /// 注册它的监听器实例 id：只有成功 bind 的监听器才登记；Drop 也据此判断表项是否是自己
    /// （同名竞争监听器 bind 失败后 Drop 不能把别人的表项删掉）。
    owner: u64,
    tx: tokio::sync::mpsc::UnboundedSender<(u64, tokio::sync::mpsc::Receiver<Vec<u8>>)>,
    allowed_sids: Vec<String>,
}

type AcceptorMap = Mutex<HashMap<String, Acceptor>>;
static ACCEPTORS: OnceLock<AcceptorMap> = OnceLock::new();
static NEXT_ACCEPTOR_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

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
    eprintln!("[weasel-rpc] on_open queued endpoint={name:?} conn_id={conn_id}");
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
        Ok(()) => {
            trace_mark("T2"); /* Server 已把任务（入站帧）放入 tokio channel */
        }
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
    /// 本监听器在 ACCEPTORS 表中的所有权标识（Drop 时只删除属于自己的表项）。
    acceptor_id: u64,
    /// accept 队列的发送端：`bind()` 成功注册端点后才连同白名单一起登记进 ACCEPTORS。
    /// 不在 `new()` 里登记——同名竞争监听器若未 bind 成功，不应覆盖/污染既有监听器的表项。
    accept_tx: tokio::sync::mpsc::UnboundedSender<(u64, tokio::sync::mpsc::Receiver<Vec<u8>>)>,
    allowed_sids: Vec<String>,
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
        Self {
            endpoint,
            registered: std::sync::atomic::AtomicBool::new(false),
            acceptor_id: NEXT_ACCEPTOR_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            accept_tx: tx,
            allowed_sids: sids,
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
        // 端点注册成功后才把 accept 队列登记进路由表（WsrOpen → weasel_rpc_on_open 查它）。
        // 竞争监听器 bind 失败（1740）不会走到这里，也就不会覆盖既有监听器的表项。
        acceptors()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                self.endpoint.clone(),
                Acceptor {
                    owner: self.acceptor_id,
                    tx: self.accept_tx.clone(),
                    allowed_sids: self.allowed_sids.clone(),
                },
            );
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
        // 只删属于自己的表项：同名竞争监听器（bind 失败、从未登记）的 Drop 不能把成功
        // 监听者的表项删掉（原实现无条件 remove 会让既有监听器的 accept 永远挂起 / 得到
        // "listener dropped"——CI 的 refuses_preexisting_listener 测试实测）。
        let mut map = acceptors().lock().unwrap_or_else(|p| p.into_inner());
        if map
            .get(&self.endpoint)
            .is_some_and(|acceptor| acceptor.owner == self.acceptor_id)
        {
            map.remove(&self.endpoint);
        }
        // TODO(RPC-GAP: multi-endpoint-teardown): 同进程多端点时，weasel_rpc_stop_listening
        // 是进程级注销；单端点 Drop 不能安全地只停本端点（微软无端点粒度注销）。故这里不调用，
        // 交给进程退出回收。对 weasel-rs 每进程仅一个服务端监听器的实际拓扑无影响。
    }
}

/// 已建立的 ncalrpc 字节流，实现 AsyncRead + AsyncWrite，供 data_frame 使用。
///
/// 同一类型承载两端角色：
/// - 客户端：两条 OS 线程共享 `binding`（WclReceive 挂起时另一线程 WclSend/WclClose 可完成，
///   已由两线程探针 CI 实证）。reader 线程独占 `conn_notify` 做同步长轮询 Receive，把收到的
///   字节交给 tokio 侧；writer 线程独占 `conn_data`，阻塞等命令做同步 Send。
/// - 服务端：`conn_id` 是可验证令牌（非裸指针），写走本地 push，读从 C 回调灌入的入站通道取。
pub struct RpcStream {
    is_server: bool,
    /// 服务端 conn 令牌（push/close_conn/client_pid/executable 用）；客户端为 0。
    conn_id: u64,
    /// 客户端连接线程控制；服务端为 None。
    conn: Option<ConnHandle>,
    server_pid: u32,
    rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    pending: Vec<u8>,
}

/// 交给客户端 writer 线程的命令。
enum ConnCmd {
    Write(Vec<u8>),
    Close,
}

/// 客户端连接的两条 OS 线程：reader 独占 conn_notify 做长轮询 Receive，
/// writer 独占 conn_data 做同步 Send。二者共享同一 binding。
/// 2027-01-02 两线程探针 CI 实证：同一 binding 上 WclReceive 挂起时另一线程的
/// WclSend / WclClose 都能完成，服务端两个调用并发执行，仍只有一条服务端连接。
/// Drop 发 Close → writer 关 conn_data（服务端 conn_release 置 closed 唤醒挂起的
/// WsrReceive）→ reader 得到 EOF 退出 → join 两线程 → 关 conn_notify、释放 binding。
struct ConnHandle {
    reader: Option<std::thread::JoinHandle<()>>,
    writer: Option<std::thread::JoinHandle<()>>,
    cmd_tx: tokio::sync::mpsc::UnboundedSender<ConnCmd>,
    binding: u64,
    conn_notify: u64,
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
        // 客户端：两条 OS 线程共享同一 binding（探针 CI 实证并发安全）：
        // - reader 线程：独占 conn_notify 做同步 WclReceive 长轮询（服务端切片）；
        // - writer 线程：独占 conn_data，阻塞等命令做同步 WclSend。
        // 这样 Receive 挂起期间按键 Send 不再被队头阻塞（单线程轮询方案的固有延迟）。
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel::<ConnCmd>();
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let writer = match std::thread::Builder::new()
            .name("weasel-ncalrpc-tx".into())
            .spawn(move || writer_thread(binding, conn_data, cmd_rx))
        {
            Ok(handle) => handle,
            Err(error) => {
                // 线程起不来：主线程负责关闭句柄、释放绑定。
                unsafe { ffi::weasel_rpc_close(binding, conn_data) };
                unsafe { ffi::weasel_rpc_close(binding, conn_notify) };
                unsafe { ffi::weasel_rpc_free_binding(binding) };
                return Err(io::Error::new(
                    error.kind(),
                    "failed to spawn ncalrpc writer thread",
                ));
            }
        };
        let reader = match std::thread::Builder::new()
            .name("weasel-ncalrpc-rx".into())
            .spawn(move || reader_thread(binding, conn_notify, tx))
        {
            Ok(handle) => handle,
            Err(error) => {
                // writer 已起：发 Close 让它关 conn_data 退出并 join，再收尾。
                let _ = cmd_tx.send(ConnCmd::Close);
                let _ = writer.join();
                unsafe { ffi::weasel_rpc_close(binding, conn_notify) };
                unsafe { ffi::weasel_rpc_free_binding(binding) };
                return Err(io::Error::new(
                    error.kind(),
                    "failed to spawn ncalrpc reader thread",
                ));
            }
        };
        Ok(Self {
            is_server: false,
            conn_id: 0,
            conn: Some(ConnHandle {
                reader: Some(reader),
                writer: Some(writer),
                cmd_tx,
                binding,
                conn_notify,
            }),
            server_pid,
            rx: Some(rx),
            pending: Vec::new(),
        })
    }

    /// 服务端：由 accept 得到的 conn_id + 入站接收端构造。
    /// 入站通道已在 weasel_rpc_on_open 授权时登记进 SERVERS，这里只取用其接收端，
    /// 不得再次 insert（会覆盖授权时登记的发送端，导致首帧丢失）。
    fn from_server_conn(conn_id: u64, inbound: tokio::sync::mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            is_server: true,
            conn_id,
            conn: None,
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

/// 客户端写线程：阻塞等命令，独占 conn_data 做同步 `WclSend`。
/// 收到 Close 或发送失败即退出；退出前关闭 conn_data —— 服务端 `conn_release` 会
/// 置 closed 并唤醒 reader 线程挂起的 `WsrReceive`（reader 因而得到 EOF 退出）。
fn writer_thread(
    binding: u64,
    conn_data: u64,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<ConnCmd>,
) {
    while let Some(cmd) = cmd_rx.blocking_recv() {
        match cmd {
            ConnCmd::Write(bytes) => {
                // SAFETY: writer 独占 conn_data；bytes 在调用期间有效。
                let status = unsafe {
                    ffi::weasel_rpc_send(binding, conn_data, bytes.as_ptr(), bytes.len() as u32)
                };
                if status != 0 {
                    break; // 连接已断（对端关闭/进程退出）
                }
            }
            ConnCmd::Close => break,
        }
    }
    // 关 conn_data：服务端 conn_release → closed=1 → reader 的 pending Receive 返回 EOF。
    unsafe { ffi::weasel_rpc_close(binding, conn_data) };
}

/// 客户端读线程：独占 conn_notify 做同步 `WclReceive` 长轮询（服务端切片）。
/// 收到数据交给 tokio 侧（blocking_send）；EOF / 出错时退出并 drop(tx) 让读侧看到 EOF。
fn reader_thread(binding: u64, conn_notify: u64, tx: tokio::sync::mpsc::Sender<Vec<u8>>) {
    const MAX_FRAME: usize = 1024 * 1024; // 与 weasel_rpc.idl 的 WEASEL_RPC_MAX_FRAME 一致
    let mut buf = vec![0u8; MAX_FRAME];
    loop {
        let mut len = MAX_FRAME as u32;
        let mut eof = 0u32;
        // SAFETY: reader 独占 conn_notify；buf 在调用期间有效。
        let st = unsafe {
            ffi::weasel_rpc_receive(binding, conn_notify, buf.as_mut_ptr(), &mut len, &mut eof)
        };
        if st != 0 {
            break;
        }
        // 先交付本轮读到的字节，再响应 EOF：WsrReceive 可能在同一次返回里既给出仍残留在
        // 队列里的数据又置 closed=1（对端写完响应后立刻断开，如 Shutdown 应答）。若因 eof
        // 先丢掉数据，客户端会得到 Disconnected 而不是那条已发出的响应（CI 实测）。
        let n = len as usize;
        if n > 0 {
            trace_mark("T7"); /* Client RPC 返回（WclReceive 带数据返回；空切片不计） */
            if tx.blocking_send(buf[..n].to_vec()).is_err() {
                break; // 接收端已释放
            }
            trace_mark("T8"); /* Client blocking_send 完成 */
        }
        if eof != 0 {
            break;
        }
    }
    // drop(tx)：读侧得到 EOF。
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
            // 客户端写：不在 tokio 线程直接调 WclSend——把帧交给 writer 线程同步发出
            // （tokio 线程不被同步 RPC 阻塞；Receive 由 reader 线程长轮询并行等待）。
            match self.conn.as_ref() {
                Some(h) => {
                    if h.cmd_tx.send(ConnCmd::Write(buf.to_vec())).is_err() {
                        return std::task::Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "ncalrpc connection closed",
                        )));
                    }
                    0
                }
                None => {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "ncalrpc connection closed",
                    )));
                }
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
        } else if let Some(mut h) = self.conn.take() {
            // 先丢弃入站接收端：reader 线程若正卡在 blocking_send（通道满、消费端已随
            // RpcStream 消失），关闭通道让它立刻拿到 Err 退出，join 才不会死锁。
            self.rx.take();
            // 客户端：Close → writer 关 conn_data 唤醒 reader 的 pending Receive → 两线程退出
            // → join 之后才关 conn_notify、释放 binding（不在线程还在用时释放）。
            let _ = h.cmd_tx.send(ConnCmd::Close);
            if let Some(writer) = h.writer.take() {
                let _ = writer.join();
            }
            if let Some(reader) = h.reader.take() {
                let _ = reader.join();
            }
            unsafe { ffi::weasel_rpc_close(h.binding, h.conn_notify) };
            unsafe { ffi::weasel_rpc_free_binding(h.binding) };
        }
    }
}

/// 基准专用（**仅 bench 二进制使用**）：绕开 tokio 客户端栈，直接调用 FFI，
/// 把「RPC Runtime + stub + 本机传输」与「Rust/tokio 调度层」的成本分开量。
/// 生产路径一律不走这里。
#[doc(hidden)]
pub mod bench_raw {
    use super::{ffi, to_io, to_utf16};
    use std::io;

    /// 仅建立绑定（`RpcBindingFromStringBindingW` + 认证信息），不发任何调用。
    pub fn bind(endpoint: &str) -> io::Result<u64> {
        let mut binding = 0u64;
        let ep = to_utf16(endpoint);
        // SAFETY: ep 在调用期间有效。
        let status = unsafe { ffi::weasel_rpc_bind(ep.as_ptr(), &mut binding) };
        if status != 0 {
            return Err(to_io(status));
        }
        Ok(binding)
    }

    /// 同步 `WclPing`（无载荷、无 context handle 的 no-op RPC）：返回 RPC 状态（0 成功）。
    pub fn ping(binding: u64) -> i32 {
        // SAFETY: binding 由 bench 持有且未释放。
        unsafe { ffi::weasel_rpc_ping(binding) }
    }

    /// 同步 `WclOpen`：返回 (conn_data, conn_notify) 两个 context handle 的整数值。
    pub fn open(binding: u64, endpoint: &str) -> io::Result<(u64, u64)> {
        let ep = to_utf16(endpoint);
        let mut conn_data = 0u64;
        let mut conn_notify = 0u64;
        let mut server_pid = 0u32;
        let mut open_status = 0u32;
        // SAFETY: binding 有效；ep 在调用期间有效。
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
            return Err(to_io(status));
        }
        if open_status != 0 {
            return Err(to_io(open_status as i32));
        }
        Ok((conn_data, conn_notify))
    }

    /// 同步 `WclSend`（一帧，走 conn_data 句柄）：返回 RPC 状态（0 成功）。
    pub fn send(binding: u64, conn_data: u64, bytes: &[u8]) -> i32 {
        // SAFETY: binding/conn_data 由 bench 持有；bytes 在调用期间有效。
        unsafe { ffi::weasel_rpc_send(binding, conn_data, bytes.as_ptr(), bytes.len() as u32) }
    }

    /// 关闭一个 context handle。
    pub fn close(binding: u64, conn: u64) -> i32 {
        // SAFETY: binding 有效；conn 为未关闭的句柄值。
        unsafe { ffi::weasel_rpc_close(binding, conn) }
    }

    /// 释放绑定句柄。
    pub fn free_binding(binding: u64) {
        // SAFETY: 所有句柄已关闭后释放。
        unsafe { ffi::weasel_rpc_free_binding(binding) };
    }

    /// QPC 读数与频率（同机跨进程可比较）。
    pub fn qpc() -> u64 {
        // SAFETY: 无参数纯查询。
        unsafe { ffi::weasel_rpc_qpc() }
    }

    pub fn qpc_freq() -> u64 {
        // SAFETY: 无参数纯查询。
        unsafe { ffi::weasel_rpc_qpc_freq() }
    }

    /// 写一条基准追踪标记（env `WEASEL_RPC_TRACE` 未启用时不输出）。
    pub fn trace_mark(tag: &str) {
        super::trace_mark(tag);
    }
}
