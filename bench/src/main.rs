//! 传输层 A/B 基准（Named Pipe vs ncalrpc）。
//!
//! 同一份源码分别编进 master(np) 与 transport/ncalrpc 两个分支——只使用两个分支
//! 完全一致的 `RpcClient` / `RpcServer` / `RpcConnection` 协议面，传输差异由
//! `weasel-common` 内部分支实现。服务端与客户端为两个进程（对齐生产拓扑：
//! TIP 在宿主进程、server 独立进程；也避免同进程特化影响计时）。
//!
//! 用法（endpoint 原样传给 RpcServer/RpcClient，np 侧由驱动传入 `\\.\pipe\` 全名）：
//!   transport-bench server     <endpoint>
//!   transport-bench pushserver <endpoint> <frames> <size>
//!   transport-bench rtt        <endpoint> <iterations> <size>
//!   transport-bench bulk       <endpoint> <frames> <size>
//!   transport-bench pushclient <endpoint> <frames> <size>
//!   transport-bench connect    <endpoint> <cycles>
//!
//! 隔离基准（仅 ncalrpc 分支有；绕开产品栈，见 `weasel_common::ncalrpc::bench_raw`）：
//!   transport-bench noopserver <endpoint>                  只注册端点，应 WclPing
//!   transport-bench noop       <endpoint> <iterations>     裸 WclPing 循环（RPC+stub+ALPC 基础成本）
//!   transport-bench rawsend    <endpoint> <frames> <size>  裸 WclSend 循环（不经 tokio 客户端）
//!   transport-bench qpcfreq                                打印 QPC 频率
//!
//! 环境变量 WEASEL_RPC_TRACE=1 时，weasel-common 各层与 ping_once 会往 stderr 打
//! `TRACE <tag> <qpc>`（T0..T8、B0/B1），由 bench/trace_rtt.py 汇总时间线。
//!
//! 输出行协议（供 bench/run_bench.py 解析）：
//!   S <scenario> <size> <idx> <micros>        单样本
//!   SUMMARY <scenario> <count> <size> <...>   汇总（rtt/connect/noop_rpc/raw_wclsend 给中位数与 p90，
//!                                             bulk/pushsend/pushrecv 给总耗时 µs）
//!   LAGGED <n>                                pushclient 丢弃帧计数（非零则该样本作废）

use std::time::{Duration, Instant};
use tokio::sync::broadcast::error::RecvError;
use weasel_common::{
    message::{Envelope, LogEvent, Ping, Pong, envelope::Payload},
    rpc::{RpcClient, RpcError, RpcServer},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(mode) = args.first().map(String::as_str) else {
        eprintln!("usage: transport-bench <server|pushserver|rtt|bulk|pushclient|connect> ...");
        std::process::exit(2)
    };
    let endpoint = args.get(1).cloned().unwrap_or_default();
    let num = |i: usize| -> Result<usize, Box<dyn std::error::Error>> {
        args.get(i)
            .map(|v| v.parse::<usize>())
            .transpose()?
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing number").into()
            })
    };
    match mode {
        "server" => {
            server(&endpoint).await;
        }
        "pushserver" => pushserver(&endpoint, num(2)?, num(3)?).await?,
        "rtt" => rtt(&endpoint, num(2)?, num(3)?).await?,
        "bulk" => bulk(&endpoint, num(2)?, num(3)?).await?,
        "pushclient" => pushclient(&endpoint, num(2)?, num(3)?).await?,
        "connect" => connect(&endpoint, num(2)?).await?,
        "noopserver" => noopserver(&endpoint).await?,
        "noop" => noop(&endpoint, num(2)?)?,
        "rawsend" => rawsend(&endpoint, num(2)?, num(3)?)?,
        "qpcfreq" => println!("{}", weasel_common::ncalrpc::bench_raw::qpc_freq()),
        other => {
            eprintln!("ERR unknown mode {other}");
            std::process::exit(2)
        }
    }
    Ok(())
}

fn blob(size: usize) -> String {
    "a".repeat(size)
}

fn log_event(text: &str) -> Payload {
    Payload::LogEvent(LogEvent {
        level: "bench".into(),
        text: text.into(),
    })
}

async fn connect_retry(endpoint: &str) -> Result<RpcClient, RpcError> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match RpcClient::connect(endpoint).await {
            Ok(client) => return Ok(client),
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn ping_once(client: &RpcClient, text: &str) -> Result<u64, RpcError> {
    use weasel_common::ncalrpc::bench_raw::trace_mark;
    let start = Instant::now();
    trace_mark("B0");
    let reply = client
        .request(Payload::Ping(Ping { text: text.into() }))
        .await?;
    trace_mark("B1");
    let micros = start.elapsed().as_micros() as u64;
    match reply.payload {
        Some(Payload::Pong(Pong { text: echoed })) if echoed.len() == text.len() => Ok(micros),
        _ => Err(RpcError::UnexpectedResponse),
    }
}

/// 有序同步点：Ping 与事件共用同一条 FIFO，服务端回 Pong 前必已排空前序事件。
async fn sync_ping(client: &RpcClient) -> Result<(), RpcError> {
    let _ = ping_once(client, "sync").await?;
    Ok(())
}

fn percentiles(samples: &mut Vec<u64>) -> (u64, u64) {
    samples.sort_unstable();
    let n = samples.len().max(1) - 1;
    (samples[n / 2], samples[(n * 9) / 10])
}

/// 回显服务：Ping -> Pong，其余消息只计数排空。供 rtt/bulk/connect 场景使用。
async fn server(endpoint: &str) {
    let server = RpcServer::new(endpoint.to_string());
    if let Err(error) = server.bind().await {
        eprintln!("ERR bind: {error}");
        std::process::exit(3);
    }
    let mut consecutive_errors = 0usize;
    loop {
        let connection = match server.accept().await {
            Ok(connection) => {
                consecutive_errors = 0;
                connection
            }
            // 连续失败说明端点被占/参数坏：响亮退出，不在 Err 上忙循环。
            Err(error) => {
                consecutive_errors += 1;
                eprintln!("ERR accept #{consecutive_errors}: {error}");
                if consecutive_errors >= 5 {
                    std::process::exit(4);
                }
                continue;
            }
        };
        tokio::spawn(async move {
            loop {
                match connection.recv().await {
                    Ok(Some(envelope)) => {
                        if envelope.request_id == 0 {
                            continue;
                        }
                        if let Some(Payload::Ping(ping)) = &envelope.payload {
                            let pong = Envelope {
                                request_id: envelope.request_id,
                                payload: Some(Payload::Pong(Pong {
                                    text: ping.text.clone(),
                                })),
                            };
                            if connection.send(&pong).await.is_err() {
                                break;
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        });
    }
}

/// 服务端推送 N 帧 LogEvent；先等 ready Ping 对齐起跑线。
async fn pushserver(
    endpoint: &str,
    frames: usize,
    size: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let server = RpcServer::new(endpoint.to_string());
    server.bind().await?;
    let connection = server.accept().await?;
    loop {
        // 对端断开（Ok(None) / Err）时立即退出，避免在空流上忙循环。
        let envelope = match connection.recv().await {
            Ok(Some(envelope)) => envelope,
            Ok(None) => return Ok(()),
            Err(error) => {
                eprintln!("ERR pushserver recv: {error}");
                return Ok(());
            }
        };
        if envelope.request_id != 0 {
            if let Some(Payload::Ping(ping)) = &envelope.payload {
                if ping.text == "ready" {
                    let pong = Envelope {
                        request_id: envelope.request_id,
                        payload: Some(Payload::Pong(Pong {
                            text: "ready".into(),
                        })),
                    };
                    connection.send(&pong).await?;
                    break;
                }
            }
        }
    }
    let text = blob(size);
    let start = Instant::now();
    for _ in 0..frames {
        connection
            .send(&Envelope {
                request_id: 0,
                payload: Some(log_event(&text)),
            })
            .await?;
    }
    println!(
        "SUMMARY pushsend {frames} {size} {}",
        start.elapsed().as_micros()
    );
    // 保持存活直到客户端断开（recv 结束），由驱动结束进程。
    while let Ok(Some(_)) = connection.recv().await {}
    Ok(())
}

async fn rtt(
    endpoint: &str,
    iterations: usize,
    size: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = connect_retry(endpoint).await?;
    let text = blob(size);
    for _ in 0..32 {
        ping_once(&client, &text).await?;
    }
    let mut samples = Vec::with_capacity(iterations);
    for index in 0..iterations {
        let micros = ping_once(&client, &text).await?;
        println!("S rtt {size} {index} {micros}");
        samples.push(micros);
    }
    let (median, p90) = percentiles(&mut samples);
    println!("SUMMARY rtt {iterations} {size} {median} {p90}");
    Ok(())
}

/// 客户端 -> 服务端事件流吞吐：publish 满队时按 200 µs 退避，可持续速率即服务端排空速率。
async fn bulk(
    endpoint: &str,
    frames: usize,
    size: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = connect_retry(endpoint).await?;
    let text = blob(size);
    // publish 走有界 FIFO（CLIENT_OUTBOUND_CAPACITY=32），且队满时 weasel 会
    // *设计性关闭连接*（queue_error: Full -> closed=true + Overloaded），所以不能
    // 指望"重试恢复"。用远小于容量的突发 + 有序 Ping 同步节流：Ping 与事件共用
    // 同一条有序出站队列，服务端回 Pong 前必然已排空前序事件，于是下一突发安全。
    // 两端容量相同（同一份 limits.rs），np 与 rpc 的对比仍公平。
    const BURST: usize = 16;
    for _ in 0..BURST {
        let _ = client.publish(log_event(&text));
    }
    sync_ping(&client).await?;
    let start = Instant::now();
    let mut sent = BURST;
    while sent < frames {
        let burst = BURST.min(frames - sent);
        for _ in 0..burst {
            client
                .publish(log_event(&text))
                .map_err(|e| format!("publish at {sent}: {e:?}"))?;
            sent += 1;
        }
        sync_ping(&client).await?;
    }
    println!(
        "SUMMARY bulk {frames} {size} {}",
        start.elapsed().as_micros()
    );
    Ok(())
}

async fn pushclient(
    endpoint: &str,
    frames: usize,
    size: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = connect_retry(endpoint).await?;
    let mut receiver = client.subscribe();
    let _ = client
        .request(Payload::Ping(Ping {
            text: "ready".into(),
        }))
        .await?;
    let start = Instant::now();
    let mut got = 0usize;
    let mut lagged = 0usize;
    while got < frames {
        // 保险：10 秒没有任何入站消息说明订阅丢了帧（Lagged 后 got 永远到不了 frames），
        // 直接失败退出，避免挂到驱动的 300s 超时。
        let recv = match tokio::time::timeout(Duration::from_secs(10), receiver.recv()).await {
            Ok(recv) => recv,
            Err(_) => {
                eprintln!("ERR pushclient stalled: got={got}/{frames} lagged={lagged}");
                std::process::exit(5);
            }
        };
        match recv {
            Ok(envelope) => {
                if envelope.request_id == 0
                    && matches!(envelope.payload, Some(Payload::LogEvent(_)))
                {
                    got += 1;
                }
            }
            Err(RecvError::Lagged(n)) => lagged += n as usize,
            Err(RecvError::Closed) => break,
        }
    }
    println!(
        "SUMMARY pushrecv {frames} {size} {}",
        start.elapsed().as_micros()
    );
    if lagged > 0 {
        println!("LAGGED {lagged}");
    }
    Ok(())
}

/// 连接建立成本：connect + 一次小 Ping + disconnect 的完整周期。
async fn connect(endpoint: &str, cycles: usize) -> Result<(), Box<dyn std::error::Error>> {
    let text = blob(4);
    let mut samples = Vec::with_capacity(cycles);
    let mut retries = 0usize;
    for index in 0..cycles {
        let start = Instant::now();
        // np 每轮拆/建管道实例，紧接着的重连会短暂遇到"管道不存在"(NotFound/2)；
        // ncalrpc 对应的是服务端刚起、endpoint 还没注册到 RPC 运行时时的
        // RPC_S_SERVER_UNAVAILABLE(1722)。两者都是传输瞬时态，同样做短重试；
        // 计时仍是"从开始到成功建立+一次 Ping"的墙钟，重试次数单独计数、不塞进样本。
        let client = loop {
            match RpcClient::connect(endpoint).await {
                Ok(client) => break client,
                Err(RpcError::Io(error))
                    if matches!(error.raw_os_error(), Some(2) | Some(1722))
                        && start.elapsed() < Duration::from_secs(5) =>
                {
                    retries += 1;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(error) => return Err(error.into()),
            }
        };
        let _ = ping_once(&client, &text).await?;
        client.disconnect().await;
        let micros = start.elapsed().as_micros() as u64;
        println!("S connect 4 {index} {micros}");
        samples.push(micros);
    }
    let (median, p90) = percentiles(&mut samples);
    println!("SUMMARY connect {cycles} 4 {median} {p90}");
    if retries > 0 {
        println!("CONNECT_RETRIES {retries}");
    }
    Ok(())
}

/// 隔离基准 1 的服务端：只注册端点（WclPing 是 no-op RPC，不需要 Open/context handle）。
async fn noopserver(endpoint: &str) -> Result<(), Box<dyn std::error::Error>> {
    let listener = weasel_common::ncalrpc::PipeListener::new(endpoint.to_string(), true);
    listener.bind()?;
    std::future::pending::<()>().await;
    Ok(())
}

/// 隔离基准 1（Ncalrpc No-op RPC）：裸 `WclPing` 循环，测 RPC Runtime + Stub + 本地传输的
/// 基础成本。客户端不经 tokio/产品栈，服务端只需注册接口。
fn noop(endpoint: &str, iterations: usize) -> Result<(), Box<dyn std::error::Error>> {
    use weasel_common::ncalrpc::bench_raw as raw;
    let binding = raw::bind(endpoint)?;
    let freq = raw::qpc_freq() as f64;
    // 服务端 endpoint 可能还没注册好（进程刚起）：1722 属瞬时态，短暂重试。
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let status = raw::ping(binding);
        if status == 0 {
            break;
        }
        if status == 1722 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        eprintln!("ERR noop ping st={status}");
        std::process::exit(3);
    }
    for _ in 0..16 {
        let status = raw::ping(binding);
        if status != 0 {
            eprintln!("ERR noop ping st={status}");
            std::process::exit(3);
        }
    }
    let mut samples = Vec::with_capacity(iterations);
    for index in 0..iterations {
        let t0 = raw::qpc();
        let status = raw::ping(binding);
        let t1 = raw::qpc();
        if status != 0 {
            eprintln!("ERR noop ping st={status} at {index}");
            std::process::exit(3);
        }
        let micros = ((t1 - t0) as f64 * 1e6 / freq) as u64;
        println!("S noop_rpc 0 {index} {micros}");
        samples.push(micros);
    }
    let (median, p90) = percentiles(&mut samples);
    println!("SUMMARY noop_rpc {iterations} 0 {median} {p90}");
    raw::free_binding(binding);
    Ok(())
}

/// 隔离基准 2（Ncalrpc 实际 WclSend，但不经过 Tokio）：客户端裸 FFI 直发带载荷的帧，
/// 服务端是产品 `server`（manager → 入站 channel → tokio task 照常跑）。测「RPC 调用 +
/// 服务端 manager/入站」与产品全链路（tokio 客户端 + 应答往返）之间的差距。
fn rawsend(endpoint: &str, frames: usize, size: usize) -> Result<(), Box<dyn std::error::Error>> {
    use weasel_common::ncalrpc::bench_raw as raw;
    let text = blob(size);
    let envelope = Envelope {
        request_id: 0,
        payload: Some(log_event(&text)),
    };
    let frame = weasel_common::rpc::encode_envelope_frame(&envelope)?;
    let binding = raw::bind(endpoint)?;
    // 服务端 endpoint 可能还没注册好（进程刚起）：短暂重试 open。
    let (conn_data, conn_notify) = {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match raw::open(binding, endpoint) {
                Ok(handles) => break handles,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
    };
    let freq = raw::qpc_freq() as f64;
    let mut samples = Vec::with_capacity(frames);
    for index in 0..frames {
        let t0 = raw::qpc();
        let status = raw::send(binding, conn_data, &frame);
        let t1 = raw::qpc();
        if status != 0 {
            eprintln!("ERR rawsend st={status} at {index}");
            std::process::exit(3);
        }
        let micros = ((t1 - t0) as f64 * 1e6 / freq) as u64;
        println!("S raw_wclsend {size} {index} {micros}");
        samples.push(micros);
    }
    let (median, p90) = percentiles(&mut samples);
    println!("SUMMARY raw_wclsend {frames} {size} {median} {p90}");
    raw::close(binding, conn_data);
    raw::close(binding, conn_notify);
    raw::free_binding(binding);
    Ok(())
}
