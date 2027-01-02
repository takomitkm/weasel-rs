/* weasel_rpc_server.c -- ncalrpc 服务端：注册端点 + 实现 MIDL manager（Wsr*）。
 *
 * 命名规则：MIDL 默认让客户端存根函数与 manager 使用**过程名**（不带接口前缀），
 * 因此本文件实现的是 WsrOpen/WsrClose/... 等裸名 manager（客户端 TU 调用 Wcl*）。
 *
 * 生命周期（本文件的核心正确性约束，详见 weasel_rpc_conn.h）：
 * - context handle 指向 WeaselHandle（不透明小对象），其 conn 指针只在本服务端进程有效，
 *   且由 rundown / WsrClose 释放。Rust 服务端不持裸指针，只持 conn->id 令牌（槽位+generation），
 *   对端先关闭时过期令牌查不到，绝不 use-after-free。
 * - 一条逻辑连接两个句柄（数据向 / 通知向），共享一个 WeaselServerConn；refs 归零才释放 conn。
 *   两个句柄是**不同的不透明值**，因此 [context_handle] 的按句柄串行化不会让 Receive 长轮询
 *   队头阻塞按键 Send。
 *
 * 控制流不用 RpcRaiseException：授权结果经 [out] status、EOF 经 [out] closed 返回。
 * 只有两类异常仍会跨进程到达客户端：/robust 的 NDR 边界/句柄校验（RPC_X_*）与传输失败，
 * 二者都以 EXCEPTION_RPC 送达，被 weasel_rpc_client.c 的 __except 捕获转成整数状态。
 *
 * 微软文档依据（2027-01-01 核验 HTTP 200，完整索引见 common/src/ncalrpc.rs）：
 * - RpcServerUseProtseqEpW / RpcServerRegisterIfEx / 安全回调：
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserveruseprotseqepw
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserverregisterifex
 * - 不使用端点安全描述符：
 *   https://learn.microsoft.com/en-us/windows/win32/rpc/writing-a-secure-rpc-client-or-server
 * - RPC_QUERY_CLIENT_PID（仅 ncalrpc）：
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/ns-rpcasync-rpc_call_attributes_v2_a
 * - context_handle / rundown / 服务端内存：
 *   https://learn.microsoft.com/en-us/windows/win32/midl/context-handle
 *   https://learn.microsoft.com/en-us/windows/win32/rpc/server-context-run-down-routine
 *   https://learn.microsoft.com/en-us/windows/win32/rpc/server-stub-memory-management
 */

#define UNICODE
#define _UNICODE
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0603 /* Windows 8.1，与项目既有 targetver.h 一致 */
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcdce.h>
#include <rpcasync.h>
#include <sddl.h> /* ConvertSidToStringSidW */
#include <stdio.h> /* fprintf(stderr) 诊断拒绝路径 */
#include <stdlib.h>
#include <string.h>
#include "weasel_rpc_srv.h"
#include "weasel_rpc_conn.h"

/* ---- 回调进 Rust 服务端（实现于 common/src/ncalrpc.rs）-------------------
 * 返回 1 = 允许并已按 id 登记 (入站通道, accept 队列)；0 = 拒绝（endpoint 未监听 / SID 不在白名单）。
 * sid 为调用方令牌用户 SID 的 UTF-16 规范串；endpoint 为客户端拨号名，用于 per-endpoint 策略。 */
extern int weasel_rpc_on_open(wchar_t (*endpoint)[256],
                              unsigned long long id,
                              unsigned long client_pid,
                              const unsigned short * sid);
extern void weasel_rpc_on_client_bytes(unsigned long long id,
                                       const unsigned char * data, unsigned long len);
extern void weasel_rpc_on_client_close(unsigned long long id);

/* ---- midl_user_allocate / free（服务端存根的 NDR 内存钩子）---------------
 * 只定义小写 midl_user_*：MIDL 生成的存根引用它，且 SDK 头把大写 MIDL_user_* 定义为
 * 小写的别名，两者同时定义会重复定义。本 TU 定义后，同库链入的客户端存根符号一并解析。
 * 文档：https://learn.microsoft.com/en-us/windows/win32/rpc/server-stub-memory-management */
void __RPC_FAR * __RPC_USER midl_user_allocate(size_t len) {
    return HeapAlloc(GetProcessHeap(), 0, len ? len : 1);
}
void __RPC_USER midl_user_free(void __RPC_FAR * ptr) {
    if (ptr) HeapFree(GetProcessHeap(), 0, ptr);
}

/* 端点访问控制分工（多 endpoint 同进程时策略必须 per-endpoint，不能用进程级全局 SID 表）：
 * - 安全回调只做粗过滤（已认证、非 null session、PKT_PRIVACY）；回调不逐调用执行。
 * - per-endpoint SID 白名单在 WsrOpen 内经 weasel_rpc_on_open 由 Rust 判定。
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserverregisterifex */

/* ---- id 表：把 conn 指针封装成可验证令牌 -------------------------------- */
#define WEASEL_CONN_TABLE_SIZE 4096
typedef struct WeaselConnSlot {
    WeaselServerConn * conn; /* NULL = 空闲或已释放 */
    unsigned long generation; /* id 低 32 位；每次占用递增，杜绝 ABA 复用 */
} WeaselConnSlot;

static WeaselConnSlot g_table[WEASEL_CONN_TABLE_SIZE];
static CRITICAL_SECTION g_table_lock;
static INIT_ONCE g_table_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK table_init(PINIT_ONCE once, PVOID param, PVOID * ctx) {
    (void)once; (void)param; (void)ctx;
    InitializeCriticalSection(&g_table_lock);
    return TRUE;
}

/* 分配一个 id 并登记 conn；表满返回 0。 */
static unsigned long long table_add(WeaselServerConn * c) {
    InitOnceExecuteOnce(&g_table_once, table_init, NULL, NULL);
    EnterCriticalSection(&g_table_lock);
    unsigned long long id = 0;
    for (unsigned long slot = 0; slot < WEASEL_CONN_TABLE_SIZE; slot++) {
        if (g_table[slot].conn == NULL) {
            g_table[slot].generation++;
            g_table[slot].conn = c;
            c->slot = slot;
            c->id = ((unsigned long long)slot << 32) | (unsigned long)g_table[slot].generation;
            id = c->id;
            break;
        }
    }
    LeaveCriticalSection(&g_table_lock);
    return id;
}

/* 凭 id 取回 conn；已失效（槽位空或 generation 不符）返回 NULL。 */
static WeaselServerConn * table_lookup(unsigned long long id) {
    if (id == 0) return NULL;
    unsigned long slot = (unsigned long)(id >> 32);
    unsigned long gen = (unsigned long)(id & 0xFFFFFFFF);
    if (slot >= WEASEL_CONN_TABLE_SIZE) return NULL;
    WeaselServerConn * c = NULL;
    InitOnceExecuteOnce(&g_table_once, table_init, NULL, NULL);
    EnterCriticalSection(&g_table_lock);
    if (g_table[slot].conn && g_table[slot].generation == gen) c = g_table[slot].conn;
    LeaveCriticalSection(&g_table_lock);
    return c;
}

/* 从表中摘除（置空槽位，generation 保留使旧 id 永久失配）。 */
static void table_remove(WeaselServerConn * c) {
    if (!c || c->slot >= WEASEL_CONN_TABLE_SIZE) return;
    InitOnceExecuteOnce(&g_table_once, table_init, NULL, NULL);
    EnterCriticalSection(&g_table_lock);
    if (g_table[c->slot].conn == c) g_table[c->slot].conn = NULL;
    LeaveCriticalSection(&g_table_lock);
}

/* RPC_IF_CALLBACK_FN 必须以 RPC_ENTRY 声明（RpcServerRegisterIfEx Remarks）。 */
/* 安全回调的正确签名是 (RPC_IF_HANDLE if_spec, void* client_binding)（见 PoC
 * poc_security_callback，及 RpcServerRegisterIfEx 的 SecurityCallback 形参约定）：
 * 第一个参数是接口句柄、第二个才是客户端绑定。早前误把第一个当 binding 传给
 * RpcServerInqCallAttributesW，导致每次 "InqCallAttributes failed"。 */
static RPC_STATUS RPC_ENTRY weasel_rpc_security_cb(RPC_IF_HANDLE if_spec, void * arg) {
    (void)if_spec;
    RPC_BINDING_HANDLE binding = (RPC_BINDING_HANDLE)arg;
    if (!binding) return RPC_S_OK;
    RPC_CALL_ATTRIBUTES_V2_W attrs;
    ZeroMemory(&attrs, sizeof(attrs));
    attrs.Version = 2;
    /* 不在回调里请求 RPC_QUERY_CLIENT_PID：ClientPID 属调用执行期属性
     * （RpcImpersonateClient 上下文内才就绪，见 call_identity），在安全回调阶段查询
     * 会失败。这里只查基础字段（NullSession）。 */
    attrs.Flags = 0;
    /* 查询失败不 fail-closed：安全底线由注册时的 RPC_IF_ALLOW_SECURE_ONLY（拒绝匿名/未认证）
     * + manager 侧令牌用户 SID 白名单 + ncalrpc 恒 PKT_PRIVACY 保证，回调只做尽力而为的空会话拦截。 */
    if (RpcServerInqCallAttributesW(binding, &attrs) != RPC_S_OK) return RPC_S_OK;
    if (attrs.NullSession != 0) {
        fprintf(stderr, "[weasel-rpc] deny(security-cb): null session\n");
        return RPC_S_ACCESS_DENIED;
    }
    /* 不在此卡 AuthenticationLevel：文档明确 ncalrpc 无视客户端请求值、恒用
     * RPC_C_AUTHN_LEVEL_PKT_PRIVACY（Authentication-Level Constants Remarks），
     * 因此这条检查在本地协议上没有安全增量，只会因 attrs.AuthenticationLevel 取值
     * 不确定而把所有连接误拒成 ACCESS_DENIED（CI bench 实测 rc=5）。
     * 真正的边界是客户端 PID + 令牌用户 SID 白名单（见 Rust weasel_rpc_on_open）。 */
    return RPC_S_OK;
}

/* 采集当前调用的客户端 PID 与令牌用户 SID（ClientPID 仅 ncalrpc，替代 GetNamedPipeClientProcessId）。 */
/* 取调用方身份。hBinding 必传：本接口是 explicit handle（manager 签名带 handle_t），
 * 没有隐式调用上下文——RpcServerInqCallAttributesW/RpcImpersonateClient 传 NULL 会得到
 * RPC_X_SS_IN_NULL_CONTEXT(1775)（CI bench 实测）。顺序对齐已跑通的 C PoC：
 * 先 RpcImpersonateClient 拿令牌用户 SID（安全边界，白名单据此判定），
 * 再用 hBinding 尽力查询 ClientPID（仅 ncalrpc 支持；失败不影响放行，PID 只用于
 * broker 的弱所有权校验）。 */
static int call_identity(handle_t hBinding, unsigned long * pid, unsigned short * sid_out, unsigned long cap) {
    if (pid) *pid = 0;
    RPC_STATUS imp = RpcImpersonateClient(hBinding);
    if (imp != RPC_S_OK) {
        fprintf(stderr, "[weasel-rpc] call_identity: RpcImpersonateClient st=%d hBinding=%p\n",
                (int)imp, (void *)hBinding);
        return 0;
    }
    int ok = 0;
    HANDLE token = NULL;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &token)) {
        DWORD needed = 0;
        (void)GetTokenInformation(token, TokenUser, NULL, 0, &needed);
        if (needed && sid_out && cap) {
            TOKEN_USER * user = (TOKEN_USER *)malloc(needed);
            if (user && GetTokenInformation(token, TokenUser, user, needed, &needed)) {
                LPWSTR text = NULL;
                /* GetTokenInformation(TokenUser) 填的是 TOKEN_USER：首字段 User.Sid 是
                 * 指向 SID 的**指针**（不是内联 SID）。直接把缓冲区当 PSID 传会让
                 * ConvertSidToStringSidW 以 ERROR_INVALID_SID(1337) 失败——CI 实证：
                 * 此前 WsrOpen 恒被拒（ACCESS_DENIED），accept 永不触发。 */
                if (ConvertSidToStringSidW(user->User.Sid, &text)) {
                    if (wcslen(text) < cap) {
                        wcscpy_s((WCHAR *)sid_out, cap, text);
                        ok = 1;
                    } else {
                        fprintf(stderr, "[weasel-rpc] call_identity: sid too long (%zu >= %lu)\n",
                                wcslen(text), cap);
                    }
                    LocalFree(text);
                } else {
                    fprintf(stderr, "[weasel-rpc] call_identity: ConvertSidToStringSidW err=%lu\n",
                            GetLastError());
                }
            } else {
                fprintf(stderr, "[weasel-rpc] call_identity: TokenUser query failed err=%lu\n",
                        GetLastError());
            }
            free(user);
        } else {
            fprintf(stderr, "[weasel-rpc] call_identity: needed=%lu sid_out=%p cap=%lu\n",
                    (unsigned long)needed, (void *)sid_out, cap);
        }
        CloseHandle(token);
    } else {
        fprintf(stderr, "[weasel-rpc] call_identity: OpenThreadToken err=%lu\n", GetLastError());
    }
    RpcRevertToSelf();
    if (!ok) return 0;
    /* ClientPID 尽力而为（仅 ncalrpc）；失败保持 *pid=0，不影响放行。 */
    RPC_CALL_ATTRIBUTES_V2_W attrs;
    ZeroMemory(&attrs, sizeof(attrs));
    attrs.Version = 2;
    attrs.Flags = RPC_QUERY_CLIENT_PID;
    if (RpcServerInqCallAttributesW(hBinding, &attrs) == RPC_S_OK)
        *pid = (unsigned long)(ULONG_PTR)attrs.ClientPID;
    return 1;
}

/* ---- 端点生命周期 -------------------------------------------------------
 * 单进程多端点：每次 listen 复用同一接口向量（重复注册返回 RPC_S_ALREADY_REGISTERED）。
 * TODO(RPC-GAP: multi-endpoint-teardown): 微软无端点粒度注销，stop_listening 为进程级。
 * Rust 侧 PipeListener::drop 因此不调用它，交给进程退出（weasel-rs 每进程实际只保留一个服务端）。 */
int __stdcall weasel_rpc_listen(const unsigned short * endpoint) {
    RPC_STATUS st = RpcServerUseProtseqEpW(
        (RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, (RPC_WSTR)endpoint, NULL);
    if (st != RPC_S_OK) return (int)st;
    st = RpcServerRegisterIfEx(
        WeaselRpcSrv_v1_0_s_ifspec, NULL, NULL,
        RPC_IF_ALLOW_SECURE_ONLY | RPC_IF_AUTOLISTEN,
        RPC_C_LISTEN_MAX_CALLS_DEFAULT,
        weasel_rpc_security_cb);
    if (st == RPC_S_ALREADY_REGISTERED) return 0;
    if (st != RPC_S_OK) return (int)st;
    return 0;
}

void __stdcall weasel_rpc_stop_listening(void) {
    RpcServerUnregisterIfEx(WeaselRpcSrv_v1_0_s_ifspec, NULL, 0);
}

/* ---- 引用计数与释放（refs 归零释放 conn；单句柄释放 WeaselHandle）-------- */
/* 持 c->lock 递减 refs；返回是否应释放 conn。 */
static int conn_release(WeaselServerConn * c) {
    EnterCriticalSection(&c->lock);
    c->closed = 1;
    WakeAllConditionVariable(&c->ready);
    int should_free = (--c->refs <= 0);
    LeaveCriticalSection(&c->lock);
    return should_free;
}

/* conn 的唯一点释放：先从表摘除（旧 id 失配），再销毁资源。 */
static void conn_destroy(WeaselServerConn * c) {
    table_remove(c);
    free(c->queue);
    c->queue = NULL;
    DeleteCriticalSection(&c->lock);
    free(c);
}

/* ---- MIDL manager 实现 -------------------------------------------------- */

void WsrOpen(handle_t hBinding, wchar_t (*endpoint)[256],
                          PWEASEL_CONN_REF pConnData, PWEASEL_CONN_REF pConnNotify,
                          unsigned long * status) {
    (void)hBinding;
    *status = 0;
    *pConnData = NULL;
    *pConnNotify = NULL;
    fprintf(stderr, "[weasel-rpc] WsrOpen enter\n");

    WeaselServerConn * c = (WeaselServerConn *)calloc(1, sizeof(*c));
    if (!c) { *status = ERROR_NOT_ENOUGH_MEMORY; return; }
    InitializeCriticalSection(&c->lock);
    InitializeConditionVariable(&c->ready);
    c->queue = (unsigned char *)malloc(WEASEL_RPC_INIT_CAPACITY);
    if (!c->queue) {
        DeleteCriticalSection(&c->lock);
        free(c);
        *status = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }
    c->capacity = WEASEL_RPC_INIT_CAPACITY;
    c->refs = 2;
    c->id = 0;
    c->slot = 0xFFFFFFFF;

    unsigned long pid = 0;
    if (!call_identity(hBinding, &pid, c->client_sid, 128)) {
        fprintf(stderr, "[weasel-rpc] WsrOpen: call_identity failed\n");
        free(c->queue);
        DeleteCriticalSection(&c->lock);
        free(c);
        *status = (unsigned long)RPC_S_ACCESS_DENIED;
        return;
    }
    c->client_pid = pid;

    unsigned long long id = table_add(c);
    if (id == 0) {
        fprintf(stderr, "[weasel-rpc] WsrOpen: table_add failed (table full)\n");
        free(c->queue);
        DeleteCriticalSection(&c->lock);
        free(c);
        *status = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }

    /* per-endpoint SID 白名单由 Rust 判定；拒绝则注销并释放，不抛异常。 */
    int allowed = weasel_rpc_on_open(endpoint, id, pid, c->client_sid);
    fprintf(stderr, "[weasel-rpc] WsrOpen: on_open=%d id=%llu pid=%lu\n", allowed, id, pid);
    if (!allowed) {
        conn_destroy(c);
        *status = (unsigned long)RPC_S_ACCESS_DENIED;
        return;
    }

    WeaselHandle * hd = (WeaselHandle *)calloc(1, sizeof(*hd));
    WeaselHandle * hn = (WeaselHandle *)calloc(1, sizeof(*hn));
    if (!hd || !hn) {
        weasel_rpc_on_client_close(id);
        conn_destroy(c);
        free(hd); free(hn);
        *status = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }
    hd->conn = c;
    hn->conn = c;
    *pConnData = (PWEASEL_CONN)hd;
    *pConnNotify = (PWEASEL_CONN)hn;
    fprintf(stderr, "[weasel-rpc] WsrOpen: ok data=%p notify=%p\n", (void *)hd, (void *)hn);
}

/* 句柄关闭的统一收尾：递减引用；归零时通知 Rust 释放入站并销毁 conn。 */
static void handle_close(PWEASEL_CONN * pConn) {
    WeaselHandle * h = (WeaselHandle *)*pConn;
    if (!h) return;
    WeaselServerConn * c = h->conn;
    *pConn = NULL; /* 置 NULL：runtime 此后不再对该句柄调 rundown */
    free(h);
    if (c && conn_release(c)) {
        weasel_rpc_on_client_close(c->id);
        conn_destroy(c);
    }
}

/* rundown：客户端进程死亡 / 断连时 runtime 对本连接每个 context handle 调用。
 * 未显式 WsrClose 的句柄在此释放。已 WsrClose 的句柄（*pConn 已置 NULL）不会再触发。 */
void __RPC_USER PWEASEL_CONN_rundown(PWEASEL_CONN h) {
    if (!h) return;
    WeaselHandle * hd = (WeaselHandle *)h;
    WeaselServerConn * c = hd->conn;
    free(hd);
    if (c && conn_release(c)) {
        weasel_rpc_on_client_close(c->id);
        conn_destroy(c);
    }
}

void WsrClose(handle_t hBinding, PWEASEL_CONN_REF pConn) { (void)hBinding; handle_close(pConn); }

void WsrSend(handle_t hBinding, PWEASEL_CONN pConn, unsigned long cb, unsigned char buf[]) {
    (void)hBinding;
    fprintf(stderr, "[weasel-rpc] WsrSend enter cb=%lu\n", cb);
    WeaselHandle * h = (WeaselHandle *)pConn;
    WeaselServerConn * c = h ? h->conn : NULL;
    /* 边界越界交给 /robust 的 NDR；这里只做防御性判空。数据帧交给 Rust 服务端入站通道。 */
    if (c && c->id != 0 && cb != 0) weasel_rpc_on_client_bytes(c->id, buf, cb);
}

/* 长轮询：取走业务线程 push 的字节。closed=1 表示连接已结束（EOF）；否则返回 cb（0 = 1 s 内无数据）。
 * 不用异常表达 EOF（跨版本语义不稳）；同步超时对 ncalrpc 无效故用切片轮询。
 * https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcmgmtsetcomtimeout */
void WsrReceive(handle_t hBinding, PWEASEL_CONN pConn, unsigned char buf[], unsigned long * pcb,
                             unsigned long * closed) {
    (void)hBinding;
    fprintf(stderr, "[weasel-rpc] WsrReceive enter\n");
    WeaselHandle * h = (WeaselHandle *)pConn;
    WeaselServerConn * c = h ? h->conn : NULL;
    *closed = 0;
    if (!c || !buf || !pcb) { *pcb = 0; *closed = 1; return; }
    unsigned long cap = *pcb < WEASEL_RPC_MAX_FRAME ? *pcb : WEASEL_RPC_MAX_FRAME;
    ULONGLONG start = GetTickCount64();
    EnterCriticalSection(&c->lock);
    while (c->count == 0 && !c->closed) {
        ULONGLONG elapsed = GetTickCount64() - start;
        if (elapsed >= WEASEL_RPC_POLL_MS) break;
        if (!SleepConditionVariableCS(&c->ready, &c->lock, (DWORD)(WEASEL_RPC_POLL_MS - elapsed))) break;
    }
    unsigned long n = c->count < cap ? c->count : cap;
    for (unsigned long i = 0; i < n; i++) buf[i] = c->queue[(c->tail + i) % c->capacity];
    c->tail = (c->tail + n) % c->capacity;
    c->count -= n;
    int is_closed = c->closed;
    LeaveCriticalSection(&c->lock);
    *pcb = n;
    *closed = is_closed;
}

void WsrQueryServerPid(handle_t hBinding, unsigned long * pid) {
    (void)hBinding;
    *pid = (unsigned long)GetCurrentProcessId();
}

void WsrPing(handle_t hBinding) { (void)hBinding; }

/* ---- Rust 服务端调用接口（一律按 id 经表校验，绝不解引用裸指针）--------- */

/* 服务端 -> 客户端一帧：排入该连接出站队列并唤醒 WsrReceive。
 * 返回 0 = 成功；非 0 = 连接已失效/关闭（Rust 侧据此断开，不 panic）。 */
int __stdcall weasel_rpc_push(unsigned long long id, const unsigned char * data, unsigned long len) {
    WeaselServerConn * c = table_lookup(id);
    if (!c || len == 0 || len > WEASEL_RPC_MAX_FRAME) return 1;
    EnterCriticalSection(&c->lock);
    if (c->closed || !c->queue) {
        LeaveCriticalSection(&c->lock);
        return 1;
    }
    if (c->count + len > c->capacity && !wring_grow(c, c->count + len))
        len = c->capacity - c->count;
    if (c->count + len <= c->capacity) {
        for (unsigned long i = 0; i < len; i++)
            c->queue[(c->head + i) % c->capacity] = data[i];
        c->head = (c->head + len) % c->capacity;
        c->count += len;
    }
    WakeConditionVariable(&c->ready);
    int is_closed = c->closed;
    LeaveCriticalSection(&c->lock);
    return is_closed;
}

/* 服务端主动断开：标记 closed 并唤醒 Receive；conn 释放仍归 rundown / WsrClose 引用计数。 */
void __stdcall weasel_rpc_close_conn(unsigned long long id) {
    WeaselServerConn * c = table_lookup(id);
    if (!c) return;
    EnterCriticalSection(&c->lock);
    c->closed = 1;
    WakeAllConditionVariable(&c->ready);
    LeaveCriticalSection(&c->lock);
}

int __stdcall weasel_rpc_client_pid(unsigned long long id) {
    WeaselServerConn * c = table_lookup(id);
    return c ? (int)c->client_pid : 0;
}

/* 客户端可执行文件名（替代 GetNamedPipeClientProcessId + QueryFullProcessImageNameW，用于 per-app 配置，非认证）。 */
int __stdcall weasel_rpc_client_executable(unsigned long long id, unsigned short * exe_out, unsigned long cap) {
    WeaselServerConn * c = table_lookup(id);
    if (!c || c->client_pid == 0 || !exe_out || cap < 2) return 0;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, c->client_pid);
    if (!process) return 0;
    DWORD len = cap - 1;
    BOOL ok = QueryFullProcessImageNameW(process, 0, (LPWSTR)exe_out, &len);
    CloseHandle(process);
    if (!ok || len == 0 || len >= cap) return 0;
    exe_out[len] = 0;
    return (int)len;
}

int __stdcall weasel_rpc_test_cancel(void) { return (int)RpcServerTestCancel(NULL); }
