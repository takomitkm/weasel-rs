#![cfg(windows)]

//! ncalrpc 传输下的握手、帧边界与端点冲突测试。
//!
//! 原 Named Pipe 测试中的内核对象 ACL 断言（pipe_security / SDDL 字符串）随
//! ncalrpc 迁移重定向为端点冲突断言：`RpcServerUseProtseqEpW` 的
//! `RPC_S_DUPLICATE_ENDPOINT`（错误码 1740）承载了原 first-instance 保护的语义。
//! 访问控制改由安全回调 + Open manager 的 SID 白名单负责（见 ncalrpc 模块文档）。

mod support;
use prost::Message;
use std::{sync::Arc, time::Duration};
use support::ConnectionProtocol as _;
use tokio::{io::AsyncWriteExt, time::timeout};
use weasel_common::{
    data_frame,
    message::{Hello, PeerRole, Ping, Request, RpcFrame, request::Operation, rpc_frame::Body},
    ncalrpc::RpcStream,
    rpc::{self, RpcConnection, RpcError, RpcServer},
};

const DEADLINE: Duration = Duration::from_secs(5);
const CANCEL: Duration = Duration::from_millis(10);

fn name(component: &str) -> String {
    weasel_common::ncalrpc::endpoint_name(&format!("test-{component}-{}", std::process::id()))
        .unwrap()
}

/// 建立 (客户端流, 服务端连接) 对。
///
/// ncalrpc 的 accept 由 Open 回调驱动，没有 Named Pipe 的“先取消以创建首个实例”步骤，
/// 等价做法是先显式 `bind()` 注册端点（RpcStream::connect 是同步调用，只 spawn accept 的话
/// 当前任务还没 await 过、accept 任务的 bind 尚未发生 → 1722）。
async fn pair(server: Arc<RpcServer>) -> (RpcStream, RpcConnection) {
    let endpoint = server.pipe_name().to_owned();
    server.bind().await.unwrap();
    let accept = tokio::spawn(async move { server.accept().await });
    let mut client = RpcStream::connect(&endpoint).unwrap();
    let connection = accept.await.unwrap().unwrap();
    handshake(&mut client).await;
    (client, connection)
}

fn frame(id: u64) -> Vec<u8> {
    data_frame::encode(&RpcFrame {
        protocol_version: rpc::PROTOCOL_VERSION,
        body: Some(Body::Request(Request {
            id,
            operation: Some(Operation::Ping(Ping {
                text: "synthetic-test".into(),
            })),
        })),
    })
    .unwrap()
}

async fn handshake(client: &mut RpcStream) -> u64 {
    handshake_as(client, PeerRole::Tip, PeerRole::Server).await
}

async fn handshake_as(client: &mut RpcStream, peer: PeerRole, local: PeerRole) -> u64 {
    // Read first to prove the server writes hello without awaiting ours.
    let bytes = data_frame::read(client).await.unwrap().unwrap();
    let hello = RpcFrame::decode(bytes.as_slice()).unwrap();
    assert_eq!(hello.protocol_version, rpc::PROTOCOL_VERSION);
    let Some(Body::Hello(hello)) = hello.body else {
        panic!("server hello required")
    };
    assert_eq!(hello.role, local as i32);
    assert_ne!(hello.instance_id, 0);
    data_frame::write(
        client,
        &RpcFrame {
            protocol_version: rpc::PROTOCOL_VERSION,
            body: Some(Body::Hello(Hello {
                role: peer as i32,
                instance_id: 1,
            })),
        },
    )
    .await
    .unwrap();
    hello.instance_id
}

#[tokio::test]
async fn strict_listeners_reject_wrong_hello_roles() {
    timeout(DEADLINE, async {
        for (index, local, peer) in [
            (0, PeerRole::Renderer, PeerRole::Tip),
            (1, PeerRole::Renderer, PeerRole::Unspecified),
            (2, PeerRole::Server, PeerRole::Renderer),
            (3, PeerRole::Server, PeerRole::Server),
            (4, PeerRole::Server, PeerRole::Unspecified),
        ] {
            let server = Arc::new(RpcServer::with_role(
                name(&format!("role-hello-{index}")),
                local,
            ));
            let endpoint = server.pipe_name().to_owned();
            server.bind().await.unwrap();
            let accept = tokio::spawn(async move { server.accept().await });
            let mut client = RpcStream::connect(&endpoint).unwrap();
            let connection = accept.await.unwrap().unwrap();
            handshake_as(&mut client, peer, local).await;
            assert!(matches!(
                connection.recv().await,
                Err(RpcError::Protocol(_))
            ));
            assert!(connection.recv().await.unwrap().is_none());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hello_instance_is_stable_across_connections() {
    timeout(DEADLINE, async {
        let server = Arc::new(RpcServer::new(name("hello-instance")));
        let endpoint = server.pipe_name().to_owned();
        server.bind().await.unwrap();
        let accept = tokio::spawn({
            let server = server.clone();
            async move { server.accept().await }
        });
        let mut first = RpcStream::connect(&endpoint).unwrap();
        let _first_connection = accept.await.unwrap().unwrap();
        let instance = handshake(&mut first).await;
        let accept = tokio::spawn(async move { server.accept().await });
        let mut second = RpcStream::connect(&endpoint).unwrap();
        let _second_connection = accept.await.unwrap().unwrap();
        assert_eq!(handshake(&mut second).await, instance);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn business_before_hello_is_rejected_and_closes_connection() {
    timeout(DEADLINE, async {
        let server = Arc::new(RpcServer::new(name("missing-hello")));
        let endpoint = server.pipe_name().to_owned();
        server.bind().await.unwrap();
        let accept = tokio::spawn(async move { server.accept().await });
        let mut client = RpcStream::connect(&endpoint).unwrap();
        let connection = accept.await.unwrap().unwrap();
        // Consume the server hello, but send a business request instead of ours.
        assert!(data_frame::read(&mut client).await.unwrap().is_some());
        client.write_all(&frame(1)).await.unwrap();
        assert!(matches!(
            connection.recv().await,
            Err(RpcError::Protocol(_))
        ));
        assert!(connection.recv().await.unwrap().is_none());
        assert!(matches!(
            connection.send_pong(1, "must not send").await,
            Err(RpcError::Disconnected)
        ));
    })
    .await
    .unwrap();
}

#[test]
fn defaults_use_process_user_and_logon_identity() {
    let identity = weasel_common::windows_security::RuntimeIdentity::current().unwrap();
    // ncalrpc endpoint 名保留「user SID + logon SID + 组件」的会话隔离约定。
    assert!(rpc::default_pipe_name().contains(identity.user_sid()));
    assert!(rpc::default_pipe_name().contains(identity.logon_sid()));
    assert!(rpc::default_renderer_pipe_name().contains(identity.logon_sid()));
    assert_eq!(
        rpc::try_default_pipe_name().unwrap(),
        rpc::default_pipe_name()
    );
    assert_eq!(
        rpc::try_default_renderer_pipe_name().unwrap(),
        rpc::default_renderer_pipe_name()
    );
    assert_ne!(rpc::default_pipe_name(), rpc::default_renderer_pipe_name());
}

/// 端点独占断言：`RPC_S_DUPLICATE_ENDPOINT`（1740）等价于原 Named Pipe first-instance。
/// TODO(RPC-GAP: kernel-acl-inspection): ncalrpc 端点没有可查询的内核安全描述符，
/// 原 SDDL 字符串断言（D:P(D;;FA;;;NU)(A;;FA;;;<logon-sid>)）不可迁移；
/// 访问控制语义改由安全回调 + SID 白名单测试覆盖（本文件 strict_listeners_*）。
#[tokio::test]
async fn refuses_preexisting_listener_and_competing_rpc_listener() {
    timeout(DEADLINE, async {
        let name = name("first-instance");
        let server = Arc::new(RpcServer::new(&name));
        server.bind().await.unwrap();
        let competitor = RpcServer::new(&name);
        assert!(
            matches!(competitor.bind().await, Err(RpcError::Io(e)) if e.raw_os_error() == Some(1740))
        );
        let competitor2 = RpcServer::new(&name);
        assert!(
            matches!(competitor2.accept().await, Err(RpcError::Io(e)) if e.raw_os_error() == Some(1740))
        );
        // 端点独占不阻止本服务器的后续客户端。
        let accept = tokio::spawn(async move { server.accept().await });
        let _stream = RpcStream::connect(&name).unwrap();
        let _connection = accept.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_recv_preserves_partial_header_body_and_following_frame() {
    timeout(DEADLINE, async {
        let server = Arc::new(RpcServer::new(name("cancel-recv")));
        let endpoint = server.pipe_name().to_owned();
        server.bind().await.unwrap();
        let accept = tokio::spawn(async move { server.accept().await });
        let mut client = RpcStream::connect(&endpoint).unwrap();
        let connection = accept.await.unwrap().unwrap();
        handshake(&mut client).await;
        for (id, split) in [(1, 1), (2, 3), (3, 5)] {
            let bytes = frame(id);
            client.write_all(&bytes[..split]).await.unwrap();
            // Let the persistent reader consume a partial frame, then cancel only
            // the public receiver repeatedly. No decoder state may be lost.
            for _ in 0..3 {
                assert!(timeout(CANCEL, connection.recv()).await.is_err());
            }
            let mut tail = bytes[split..].to_vec();
            tail.extend(frame(id + 100));
            client.write_all(&tail).await.unwrap();
            assert_eq!(connection.recv().await.unwrap().unwrap().request_id, id);
            assert_eq!(
                connection.recv().await.unwrap().unwrap().request_id,
                id + 100
            );
        }
        drop(client);
        assert!(connection.recv().await.unwrap().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn truncated_frame_fails_only_its_connection() {
    timeout(DEADLINE, async {
        for (index, split) in [(0, 2), (1, 5)] {
            let server = Arc::new(RpcServer::new(name(&format!("truncated-{index}"))));
            let endpoint = server.pipe_name().to_owned();
            server.bind().await.unwrap();
            let accept = tokio::spawn({
                let server = server.clone();
                async move { server.accept().await }
            });
            let mut broken = RpcStream::connect(&endpoint).unwrap();
            let broken_connection = accept.await.unwrap().unwrap();
            handshake(&mut broken).await;
            let accept = tokio::spawn(async move { server.accept().await });
            let mut healthy = RpcStream::connect(&endpoint).unwrap();
            let healthy_connection = accept.await.unwrap().unwrap();
            handshake(&mut healthy).await;
            broken.write_all(&frame(1)[..split]).await.unwrap();
            assert!(timeout(CANCEL, broken_connection.recv()).await.is_err());
            drop(broken);
            assert!(matches!(broken_connection.recv().await, Err(RpcError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof));
            assert!(broken_connection.recv().await.unwrap().is_none());
            healthy.write_all(&frame(77)).await.unwrap();
            assert_eq!(healthy_connection.recv().await.unwrap().unwrap().request_id, 77);
        }
    }).await.unwrap();
}

#[tokio::test]
async fn simultaneous_connections_keep_frames_and_disconnects_isolated() {
    timeout(DEADLINE, async {
        let server = Arc::new(RpcServer::new(name("isolation")));
        let endpoint = server.pipe_name().to_owned();
        server.bind().await.unwrap();
        let accept = tokio::spawn({
            let server = server.clone();
            async move { server.accept().await }
        });
        let mut first = RpcStream::connect(&endpoint).unwrap();
        let first_connection = accept.await.unwrap().unwrap();
        handshake(&mut first).await;
        let accept = tokio::spawn(async move { server.accept().await });
        let mut second = RpcStream::connect(&endpoint).unwrap();
        let second_connection = accept.await.unwrap().unwrap();
        handshake(&mut second).await;
        let bytes = frame(11);
        first.write_all(&bytes[..2]).await.unwrap();
        second.write_all(&frame(22)).await.unwrap();
        assert_eq!(
            second_connection.recv().await.unwrap().unwrap().request_id,
            22
        );
        assert!(timeout(CANCEL, first_connection.recv()).await.is_err());
        first.write_all(&bytes[2..]).await.unwrap();
        assert_eq!(
            first_connection.recv().await.unwrap().unwrap().request_id,
            11
        );
        drop(first);
        assert!(first_connection.recv().await.unwrap().is_none());
        second.write_all(&frame(33)).await.unwrap();
        assert_eq!(
            second_connection.recv().await.unwrap().unwrap().request_id,
            33
        );
    })
    .await
    .unwrap();
}
