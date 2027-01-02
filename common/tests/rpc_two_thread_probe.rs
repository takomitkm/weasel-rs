#![cfg(windows)]

//! 探针：单个 binding + 两个不同 context handle，能否用**两个 OS 线程各跑一个同步调用**。
//!
//! 目的（决定要不要上异步 RPC）：
//! - 若 WclReceive 挂起期间 WclSend 仍能完成、服务端能同时执行两个调用、且全程只有一个
//!   服务端连接（无额外 accept），那么「同步双线程」就是可用的最简全双工方案，异步作废。
//! - 若不成立，需保留完整时间线与阻塞位置再判断。
//!
//! 约束：不改 IDL / ACF / 服务端实现；只调用一次 WsrOpen；不引入第二条连接；不用异步 RPC。
//! 服务端切片须为长挂起（weasel_rpc_conn.h 的 WEASEL_RPC_POLL_MS=1000），否则窗口太短无法证明并发。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use weasel_common::ncalrpc::{PipeListener, probe};

/// 服务端切片 1s；写在线程 R 挂起 250ms 后发起。
const SEND_AFTER: Duration = Duration::from_millis(250);
/// S 必须在 R 返回前完成；给足余量判 "卡住"。
const SLICE: Duration = Duration::from_millis(1200);

fn now_us(t0: &Instant) -> u64 {
    t0.elapsed().as_micros() as u64
}

/// 起一个原始监听器；返回 accept 计数与「已接受连接」通道（持有即保持连接存活）。
async fn spawn_listener(
    name: String,
) -> (
    Arc<AtomicUsize>,
    tokio::sync::mpsc::UnboundedReceiver<weasel_common::ncalrpc::RpcStream>,
) {
    let listener = PipeListener::new(name, true);
    listener.bind().expect("bind endpoint");
    let accepts = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let counter = accepts.clone();
    let task_name = listener.name().to_owned();
    tokio::spawn(async move {
        eprintln!("[probe] accept-task started for {task_name}");
        loop {
            match listener.accept().await {
                Ok(stream) => {
                    counter.fetch_add(1, Ordering::SeqCst);
                    eprintln!("[probe] accepted #{task_name}");
                    if tx.send(stream).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    eprintln!("[probe] accept err for {task_name}: {error}");
                    break;
                }
            }
        }
    });
    (accepts, rx)
}

fn timeline(label: &str, who: &str, start_us: u64, end_us: u64, status: i32, extra: &str) {
    eprintln!("[probe:{label}] {who}: start={start_us}us end={end_us}us status={status} {extra}");
}

/// 测试 1：R 长轮询 conn_data 挂起期间，S 能否用 conn_notify 完成 WclSend；
/// 服务端是否同时执行两个调用；是否仍只有一个 accept。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn send_completes_while_receive_pending_on_one_binding() {
    let label = "concurrent";
    let name = format!("wbprobe-conc-{}", std::process::id());
    let (accepts, mut incoming) = spawn_listener(name.clone()).await;

    // 只调用一次 WclOpen（probe::open 内部只 Open 一次）。
    let handles = probe::open(&name).expect("probe open");
    let stream = tokio::time::timeout(Duration::from_secs(5), incoming.recv())
        .await
        .expect("accept timeout")
        .expect("accepted stream");

    // 服务端读侧：记录首次收到入站字节的时刻（证明 WsrSend 在 WsrReceive 挂起期间被执行）。
    let t0 = Arc::new(Instant::now());
    let inbound_first = Arc::new(AtomicU64::new(u64::MAX));
    let inbound_bytes = Arc::new(AtomicUsize::new(0));
    {
        let stamp = t0.clone();
        let first = inbound_first.clone();
        let total = inbound_bytes.clone();
        tokio::spawn(async move {
            let mut stream = stream; // 保持连接存活直到读到数据/断开
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        first.store(now_us(&stamp), Ordering::SeqCst);
                        total.fetch_add(n, Ordering::SeqCst);
                        break;
                    }
                    Err(_) => break,
                }
            }
        });
    }

    // 线程 R：同步 Receive(conn_data)。
    let (binding, conn_data) = (handles.binding, handles.conn_data);
    let rt0 = t0.clone();
    let r_join = std::thread::spawn(move || {
        let start = now_us(&rt0);
        let (status, len, eof, data) = probe::receive(binding, conn_data);
        (start, now_us(&rt0), status, len, eof, data)
    });

    tokio::time::sleep(SEND_AFTER).await;

    // 线程 S：同步 Send(conn_notify)，此时 R 仍在 WclReceive 里挂起。
    let (sb, sn) = (handles.binding, handles.conn_notify);
    let st0 = t0.clone();
    let payload: Vec<u8> = (0u8..64).collect();
    let s_join = std::thread::spawn(move || {
        let start = now_us(&st0);
        let status = probe::send(sb, sn, &payload);
        (start, now_us(&st0), status)
    });

    let (s_start, s_end, s_status) = s_join.join().expect("S thread panicked");
    let (r_start, r_end, r_status, r_len, r_eof, r_data) =
        r_join.join().ok().unwrap_or((0, 0, -999, 0, 0, Vec::new()));
    // R join 若超时未返回则上面已阻塞；这里再断言时间线。

    timeline(
        label,
        "R receive(conn_data)",
        r_start,
        r_end,
        r_status,
        &format!("len={r_len} eof={r_eof} got={}B", r_data.len()),
    );
    timeline(
        label,
        "S send(conn_notify)",
        s_start,
        s_end,
        s_status,
        "64B payload",
    );
    let inbound = inbound_first.load(Ordering::SeqCst);
    eprintln!(
        "[probe:{label}] server: accepts={} inbound_first_us={} inbound_bytes={}",
        accepts.load(Ordering::SeqCst),
        inbound,
        inbound_bytes.load(Ordering::SeqCst)
    );

    // 判定
    assert_eq!(
        s_status, 0,
        "{label}: WclSend 在 WclReceive 挂起期间未能完成（status={s_status}）→ 需要异步"
    );
    assert!(
        s_end < r_end,
        "{label}: S 结束({s_end}us) 未早于 R 结束({r_end}us) → 两线程未能并发，同步方案不成立"
    );
    assert!(
        r_status == 0,
        "{label}: 长轮询 Receive 异常返回 status={r_status}"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "{label}: 出现了额外 accept（应为 1）"
    );
    assert_ne!(
        inbound,
        u64::MAX,
        "{label}: 服务端没收到 WsrSend 的字节 → 两个调用没被同时执行"
    );
    assert!(
        inbound < r_end,
        "{label}: 服务端收到入站({inbound}us) 晚于 Receive 返回({r_end}us) → 未并发执行"
    );
    assert!(
        s_start >= SEND_AFTER.as_micros() as u64 / 2,
        "{label}: S 起得太早"
    );

    probe::close(handles.binding, handles.conn_data);
    probe::close(handles.binding, handles.conn_notify);
    probe::free_binding(handles.binding);
}

/// 测试 2：R 挂起时服务端断连（drop 服务端流），R 是否能正常收敛、
/// 且随后的 Send 只是报错而不是崩溃/释放后使用。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receive_converges_and_no_use_after_free_on_disconnect() {
    let label = "disconnect";
    let name = format!("wbprobe-disc-{}", std::process::id());
    let (accepts, mut incoming) = spawn_listener(name.clone()).await;
    let handles = probe::open(&name).expect("probe open");
    let stream = tokio::time::timeout(Duration::from_secs(5), incoming.recv())
        .await
        .expect("accept timeout")
        .expect("accepted stream");

    let t0 = Arc::new(Instant::now());
    let (binding, conn_data, conn_notify) =
        (handles.binding, handles.conn_data, handles.conn_notify);
    let rt0 = t0.clone();
    let r_join = std::thread::spawn(move || {
        let start = now_us(&rt0);
        let (status, len, eof, _) = probe::receive(binding, conn_data);
        (start, now_us(&rt0), status, len, eof)
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    // 服务端断连：丢弃 RpcStream（内部 weasel_rpc_close_conn 标记 closed 并唤醒 Receive）。
    drop(stream);
    eprintln!("[probe:{label}] server stream dropped at {}us", now_us(&t0));

    let (r_start, r_end, r_status, r_len, r_eof) = r_join.join().expect("R panicked");
    timeline(
        label,
        "R receive(conn_data)",
        r_start,
        r_end,
        r_status,
        &format!("len={r_len} eof={r_eof} (断连后应快速返回)"),
    );
    assert!(
        r_end - r_start < SLICE.as_micros() as u64,
        "{label}: 断连后 Receive 未及时返回（{}us）→ 唤醒链有问题",
        r_end - r_start
    );

    // 断连后再发一帧：应返回错误状态，而不是崩溃/释放后使用。
    let s_status = probe::send(binding, conn_notify, b"after-disconnect");
    eprintln!("[probe:{label}] send after disconnect status={s_status}");

    // 关闭与释放：不得触碰已失效对象。
    let cd = probe::close(binding, conn_data);
    let cn = probe::close(binding, conn_notify);
    probe::free_binding(binding);
    eprintln!(
        "[probe:{label}] close(conn_data)={cd} close(conn_notify)={cn} accepts={}",
        accepts.load(Ordering::SeqCst)
    );
}

/// 测试 3：R 在 conn_data 上挂起时，关闭 conn_notify（另一线程的句柄）
/// 不能把底层连接释放掉；R 仍应正常返回。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_one_handle_does_not_free_conn_in_use() {
    let label = "half-close";
    let name = format!("wbprobe-half-{}", std::process::id());
    let (_accepts, mut incoming) = spawn_listener(name.clone()).await;
    let handles = probe::open(&name).expect("probe open");
    let stream = tokio::time::timeout(Duration::from_secs(5), incoming.recv())
        .await
        .expect("accept timeout")
        .expect("accepted stream");

    let t0 = Arc::new(Instant::now());
    let (binding, conn_data, conn_notify) =
        (handles.binding, handles.conn_data, handles.conn_notify);
    let rt0 = t0.clone();
    let r_join = std::thread::spawn(move || {
        let start = now_us(&rt0);
        let (status, len, eof, _) = probe::receive(binding, conn_data);
        (start, now_us(&rt0), status, len, eof)
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    let close_status = probe::close(binding, conn_notify);
    let ct = now_us(&t0);
    eprintln!("[probe:{label}] close(conn_notify)={close_status} at {ct}us");

    let (r_start, r_end, r_status, r_len, r_eof) = r_join.join().expect("R panicked");
    timeline(
        label,
        "R receive(conn_data)",
        r_start,
        r_end,
        r_status,
        &format!("len={r_len} eof={r_eof}"),
    );
    assert_eq!(
        r_status, 0,
        "{label}: 关掉另一个句柄影响了在用的 Receive（status={r_status}）→ 共享对象被提前释放"
    );

    // 已关闭的句柄再用来发：应报错，不崩溃。
    let s_status = probe::send(binding, conn_notify, b"on-closed-handle");
    eprintln!("[probe:{label}] send on closed conn_notify status={s_status}");

    probe::close(binding, conn_data);
    probe::free_binding(binding);
    drop(stream);
}
