/* weasel_rpc_conn.h -- 服务端连接与出站队列的共享内部定义。
 *
 * 仅由服务端 TU（weasel_rpc_server.c）使用；客户端 TU 不 include 本文件。
 * context handle (PWEASEL_CONN) 在 NDR 下对客户端不透明，其真实指针只在服务端进程有效，
 * 因此 Rust 服务端保存该指针（u64）用于 push/close/query，客户端绝不解引用它。
 */
#ifndef WEASEL_RPC_CONN_H
#define WEASEL_RPC_CONN_H

#include <windows.h>
#include <stdlib.h>

#define WEASEL_RPC_INIT_CAPACITY 65536UL
#define WEASEL_RPC_POLL_MS       1000UL

typedef struct WeaselServerConn {
    CRITICAL_SECTION lock;
    CONDITION_VARIABLE ready;
    unsigned char * queue;   /* 服务端 -> 客户端 出站字节环 */
    unsigned long head, tail, count, capacity;
    int closed;
    unsigned long client_pid;
    unsigned short client_sid[128];
} WeaselServerConn;

/* ring_grow：把环形缓冲扩容到至少 need 字节，返回是否成功。 */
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
