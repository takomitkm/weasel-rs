/* weasel_rpc_conn.h -- 服务端连接对象、句柄与环形缓冲的内部定义。
 *
 * 仅由服务端 TU（weasel_rpc_server.c）include；客户端 TU 不使用。
 *
 * 两级对象：
 * - WeaselServerConn：真正的连接状态（出站队列 + 身份），一条逻辑连接一个，引用计数 refs=2。
 * - WeaselHandle：context handle 实际指向的小对象，仅持有 conn 指针 + id 令牌。
 *   为什么要多这一层：两个 context handle（数据向 / 通知向）必须是**不同的不透明值**，
 *   否则 MIDL 按句柄值串行化时它们仍落在同一序列域，拆分就失去意义。让每个句柄指向
 *   独立的 WeaselHandle 分配（指针不同 -> 序列化域不同），但共享同一个 conn。
 *
 * 生命周期：refs 归零才真正释放 conn。每个句柄要么被 WsrClose 正常关闭（置 NULL，
 * 不再触发 rundown），要么在断连/进程死亡时由 rundown 释放——两条路径互斥，各减一次 refs。
 */
#ifndef WEASEL_RPC_CONN_H
#define WEASEL_RPC_CONN_H

#include <windows.h>
#include <stdlib.h>

#define WEASEL_RPC_INIT_CAPACITY 65536UL
/* 服务端 WsrReceive 每次最多阻塞这个切片等「服务端→客户端」数据。
 * 客户端改为双线程（reader 长轮询 Receive / writer 单独 Send）后，写不再等 Receive
 * 返回，切片只需当「最长空等」：有新数据或关闭时 weasel_rpc_push / weasel_rpc_close_conn
 * 会 WakeConditionVariable 立即唤醒，长切片不会增加时延，只减少空转唤醒
 * （单线程轮询方案时这里是 1ms）。 */
#define WEASEL_RPC_POLL_MS       1000UL

typedef struct WeaselServerConn {
    CRITICAL_SECTION lock;
    CONDITION_VARIABLE ready;
    unsigned char * queue;   /* 服务端 -> 客户端 出站字节环 */
    unsigned long head, tail, count, capacity;
    int closed;
    int refs;                /* 存活句柄数；归零释放 conn */
    unsigned long client_pid;
    unsigned short client_sid[128];
    /* 交给 Rust 侧的可验证令牌：高 32 位 = 表槽位，低 32 位 = generation。
     * conn 释放后槽位置空、generation 保留，Rust 的过期令牌一律查不到。 */
    unsigned long long id;
    unsigned long slot;
} WeaselServerConn;

typedef struct WeaselHandle {
    WeaselServerConn * conn;
} WeaselHandle;

/* 把环形缓冲扩容到至少能容纳 need 字节，并线性化已有数据。返回是否成功。 */
static int wring_grow(WeaselServerConn * c, unsigned long need) {
    unsigned long ncap = c->capacity;
    while (ncap < need) ncap *= 2;
    unsigned char * ring = (unsigned char *)malloc(ncap);
    if (!ring) return 0;
    for (unsigned long i = 0; i < c->count; i++) ring[i] = c->queue[(c->tail + i) % c->capacity];
    free(c->queue);
    c->queue = ring;
    c->capacity = ncap;
    c->head = c->count;
    c->tail = 0;
    return 1;
}

#endif /* WEASEL_RPC_CONN_H */
