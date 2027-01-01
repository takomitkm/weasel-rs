/* weasel_rpc_server.c -- ncalrpc 服务端：注册端点 + 实现 MIDL manager（WeaselRpcSrv_Wsr*）。
 *
 * 命名规则：MIDL 生成的服务端存根调用 manager 时使用 `接口名_过程名`，因此本文件的
 * manager 必须带 WeaselRpcSrv_ 前缀（客户端 TU 同理使用 WeaselRpc_Wcl*）。
 *
 * 微软文档依据（均于 2027-01-01 核验 HTTP 200，完整索引见 common/src/ncalrpc.rs）：
 * - RpcServerUseProtseqEpW（端点注册；冲突返回 RPC_S_DUPLICATE_ENDPOINT）：
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserveruseprotseqepw
 * - RpcServerRegisterIfEx（安全回调 + RPC_IF_ALLOW_SECURE_ONLY | RPC_IF_AUTOLISTEN）：
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserverregisterifex
 * - 不使用端点安全描述符（"Do Not Use Endpoint Security"）：
 *   https://learn.microsoft.com/en-us/windows/win32/rpc/writing-a-secure-rpc-client-or-server
 * - RPC_CALL_ATTRIBUTES_V2 + RPC_QUERY_CLIENT_PID（仅 ncalrpc 支持）：
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcserverinqcallattributesa
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/ns-rpcasync-rpc_call_attributes_v2_a
 * - context_handle / rundown / [out] size_is(,*pcb) 的服务端内存管理契约：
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
#include <stdlib.h>
#include <string.h>
#include "weasel_rpc_srv.h"
#include "weasel_rpc_conn.h"

#ifndef WEASEL_APP_CONNECTION_CLOSED
#define WEASEL_APP_CONNECTION_CLOSED 0x80004004L /* E_ABORT */
#endif
#ifndef WEASEL_APP_ACCESS_DENIED
#define WEASEL_APP_ACCESS_DENIED 0x80070005L /* E_ACCESSDENIED */
#endif

/* ---- 回调进 Rust 服务端（实现于 common/src/ncalrpc.rs）-------------------
 * endpoint 为 [string] wchar_t 数组参数（固定 256 容量，/robust 保证 NUL 结尾）。 */
extern void weasel_rpc_on_open(wchar_t (*endpoint)[256],
                               unsigned long long server_conn, unsigned long client_pid);
extern void weasel_rpc_on_client_bytes(unsigned long long server_conn,
                                       const unsigned char * data, unsigned long len);
extern void weasel_rpc_on_client_close(unsigned long long server_conn);

/* ---- midl_user_allocate / free（服务端存根的 NDR 内存钩子）---------------
 * MIDL 默认引用小写 `midl_user_*`，部分版本 / 头文件也声明大写 `MIDL_user_*`；
 * 两种拼写都定义在本 TU（服务端总被链入），客户端存根引用的分配器符号因此一并解析，
 * 且不会出现重复定义。若不定义，rpcrt4.dll 的默认实现也会接管，但我们会丢失堆归属控制。
 * 文档：https://learn.microsoft.com/en-us/windows/win32/rpc/server-stub-memory-management */
void __RPC_FAR * __RPC_USER midl_user_allocate(size_t len) {
    return HeapAlloc(GetProcessHeap(), 0, len ? len : 1);
}
void __RPC_USER midl_user_free(void __RPC_FAR * ptr) {
    if (ptr) HeapFree(GetProcessHeap(), 0, ptr);
}
void __RPC_FAR * __RPC_USER MIDL_user_allocate(size_t len) {
    return HeapAlloc(GetProcessHeap(), 0, len ? len : 1);
}
void __RPC_USER MIDL_user_free(void __RPC_FAR * ptr) {
    if (ptr) HeapFree(GetProcessHeap(), 0, ptr);
}

/* ---- 端点安全：允许的 SID 白名单 ---------------------------------------- */
static WCHAR * g_allowed_sids = NULL;

int weasel_rpc_set_allowed_sids(const unsigned short * sids, int count) {
    free(g_allowed_sids);
    g_allowed_sids = NULL;
    if (!sids || count <= 0) return 0;
    size_t total = 1;
    for (int i = 0; i < count; i++)
        total += wcslen((const WCHAR *)(sids + (size_t)i * 128)) + 1;
    g_allowed_sids = (WCHAR *)calloc(total, sizeof(WCHAR));
    if (!g_allowed_sids) return 0;
    for (int i = 0; i < count; i++) {
        const WCHAR * s = (const WCHAR *)(sids + (size_t)i * 128);
        if (g_allowed_sids[0]) wcscat_s(g_allowed_sids, total, L";");
        wcscat_s(g_allowed_sids, total, s);
    }
    return 1;
}

static BOOL sid_allowed(const WCHAR * sid) {
    if (!g_allowed_sids || !sid) return FALSE;
    WCHAR * copy = _wcsdup(g_allowed_sids);
    if (!copy) return FALSE;
    BOOL ok = FALSE;
    WCHAR * ctx = NULL;
    for (WCHAR * tok = wcstok_s(copy, L";", &ctx); tok; tok = wcstok_s(NULL, L";", &ctx))
        if (_wcsicmp(tok, sid) == 0) { ok = TRUE; break; }
    free(copy);
    return ok;
}

/* RPC_IF_CALLBACK_FN 必须以 RPC_ENTRY 声明（RpcServerRegisterIfEx Remarks）。
 * 回调非逐调用执行，只做认证级别 + NullSession 粗过滤；SID 白名单在 Open 中逐连接核对。 */
static RPC_STATUS RPC_ENTRY weasel_rpc_security_cb(RPC_BINDING_HANDLE binding, void * arg) {
    (void)arg;
    RPC_CALL_ATTRIBUTES_V2_W attrs;
    ZeroMemory(&attrs, sizeof(attrs));
    attrs.Version = 2;
    attrs.Flags = RPC_QUERY_CLIENT_PID; /* 仅 ncalrpc 支持 */
    if (RpcServerInqCallAttributesW(binding, &attrs) != RPC_S_OK) return RPC_S_ACCESS_DENIED;
    if (attrs.NullSession != 0) return RPC_S_ACCESS_DENIED;
    /* ncalrpc 恒强制 PKT_PRIVACY（Authentication-Level Constants Remarks） */
    if (attrs.AuthenticationLevel < RPC_C_AUTHN_LEVEL_PKT_PRIVACY) return RPC_S_ACCESS_DENIED;
    return RPC_S_OK;
}

/* 采集当前调用的客户端 PID 与令牌用户 SID。
 * ClientPID 仅 ncalrpc 支持，替代旧 GetNamedPipeClientProcessId。 */
static int call_identity(unsigned long * pid, unsigned short * sid_out, unsigned long cap) {
    RPC_CALL_ATTRIBUTES_V2_W attrs;
    ZeroMemory(&attrs, sizeof(attrs));
    attrs.Version = 2;
    attrs.Flags = RPC_QUERY_CLIENT_PID;
    if (RpcServerInqCallAttributesW(NULL, &attrs) != RPC_S_OK) return 0;
    if (pid) *pid = (unsigned long)(ULONG_PTR)attrs.ClientPID;
    if (!sid_out || cap == 0) return attrs.ClientPID ? 1 : 0;
    if (RpcImpersonateClient(NULL) != RPC_S_OK) return 0;
    HANDLE token = NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        RpcRevertToSelf();
        return 0;
    }
    DWORD needed = 0;
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &needed);
    int ok = 0;
    if (needed) {
        SID * sid = (SID *)malloc(needed);
        if (sid && GetTokenInformation(token, TokenUser, sid, needed, &needed)) {
            LPWSTR text = NULL;
            if (ConvertSidToStringSidW(sid, &text)) {
                if (wcslen(text) < cap) {
                    wcscpy_s((WCHAR *)sid_out, cap, text);
                    ok = 1;
                }
                LocalFree(text);
            }
        }
        free(sid);
    }
    CloseHandle(token);
    RpcRevertToSelf();
    return ok;
}

/* ---- 端点生命周期 -------------------------------------------------------
 * 单进程多端点：每次 listen 复用同一接口向量（RPC 允许同一 ifspec 注册多次，
 * RpcServerUnregisterIfEx 带 FullUnregister=1 会在全部注销后停止服务）。
 * TODO(RPC-GAP: multi-endpoint-teardown): 端点计数由 Rust 侧持有；若同进程需要
 * 独立注销单个端点，需要 per-endpoint 的 ifspec 副本（同一 uuid 下重复注册即
 * 返回 RPC_S_DUPLICATE_ENDPOINT），微软未提供端点粒度的注销接口。 */
int weasel_rpc_listen(const unsigned short * endpoint, const unsigned short * sid_list, int sid_count) {
    RPC_STATUS st = RpcServerUseProtseqEpW(
        (RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, (RPC_WSTR)endpoint, NULL);
    if (st != RPC_S_OK) return (int)st;
    if (!weasel_rpc_set_allowed_sids(sid_list, sid_count)) return (int)RPC_S_OUT_OF_MEMORY;
    st = RpcServerRegisterIfEx(
        WeaselRpcSrv_v1_0_s_ifspec, NULL, NULL,
        RPC_IF_ALLOW_SECURE_ONLY | RPC_IF_AUTOLISTEN,
        RPC_C_LISTEN_MAX_CALLS_DEFAULT,
        weasel_rpc_security_cb);
    if (st == RPC_S_ALREADY_REGISTERED) return 0; /* 同进程第二个端点复用已注册接口 */
    if (st != RPC_S_OK) return (int)st;
    return 0;
}

void weasel_rpc_stop_listening(void) {
    RpcServerUnregisterIfEx(WeaselRpcSrv_v1_0_s_ifspec, NULL, 0);
    free(g_allowed_sids);
    g_allowed_sids = NULL;
}

/* ---- MIDL manager 实现 -------------------------------------------------- */

void WeaselRpcSrv_WsrOpen(handle_t hBinding, wchar_t (*endpoint)[256], PWEASEL_CONN_REF pConn) {
    (void)hBinding;
    WeaselServerConn * c = (WeaselServerConn *)calloc(1, sizeof(*c));
    if (!c) RpcRaiseException(ERROR_NOT_ENOUGH_MEMORY);
    InitializeCriticalSection(&c->lock);
    InitializeConditionVariable(&c->ready);
    c->queue = (unsigned char *)malloc(WEASEL_RPC_INIT_CAPACITY);
    if (!c->queue) {
        DeleteCriticalSection(&c->lock);
        free(c);
        RpcRaiseException(ERROR_NOT_ENOUGH_MEMORY);
    }
    c->capacity = WEASEL_RPC_INIT_CAPACITY;
    unsigned long pid = 0;
    if (!call_identity(&pid, c->client_sid, 128) || !sid_allowed((const WCHAR *)c->client_sid)) {
        free(c->queue);
        DeleteCriticalSection(&c->lock);
        free(c);
        RpcRaiseException(WEASEL_APP_ACCESS_DENIED);
    }
    c->client_pid = pid;
    *pConn = (PWEASEL_CONN)c;
    weasel_rpc_on_open(endpoint, (unsigned long long)(UINT_PTR)c, pid);
}

/* rundown：命名规则 = context handle 类型名 + "_rundown"。客户端进程死亡 /
 * 断连时 runtime 对本连接打开的每个 context handle 调用；内存只在这里释放，
 * 因此 Rust 侧主动断开只标记 closed，不 free（避免悬垂指针）。 */
void __RPC_USER PWEASEL_CONN_rundown(PWEASEL_CONN h) {
    WeaselServerConn * c = (WeaselServerConn *)h;
    if (!c) return;
    weasel_rpc_on_client_close((unsigned long long)(UINT_PTR)c);
    EnterCriticalSection(&c->lock);
    c->closed = 1;
    WakeAllConditionVariable(&c->ready);
    LeaveCriticalSection(&c->lock);
    free(c->queue);
    c->queue = NULL;
    DeleteCriticalSection(&c->lock);
    free(c);
}

void WeaselRpcSrv_WsrClose(PWEASEL_CONN_REF pConn) {
    PWEASEL_CONN h = *pConn;
    if (h) {
        /* 正常关闭同样走 rundown 语义（释放内存），然后置 NULL。 */
        PWEASEL_CONN_rundown(h);
        *pConn = NULL;
    }
}

void WeaselRpcSrv_WsrSend(PWEASEL_CONN pConn, unsigned long cb, unsigned char buf[]) {
    WeaselServerConn * c = (WeaselServerConn *)pConn;
    if (!c || !c->queue || cb == 0 || cb > WEASEL_RPC_MAX_FRAME) {
        RpcRaiseException(RPC_X_INVALID_BOUND);
    }
    weasel_rpc_on_client_bytes((unsigned long long)(UINT_PTR)c, buf, cb);
}

/* 长轮询：最多 WEASEL_RPC_POLL_MS 取走业务线程 push 的字节。
 * 无数据超时返回 cb=0；连接已关闭且无残留数据时抛 WEASEL_APP_CONNECTION_CLOSED，
 * 客户端存根把它作为 RPC 异常传回 Rust reader（EOF）。
 * 同步超时 API 对 ncalrpc 无效（RpcMgmtSetComTimeout Remarks），故用切片轮询。 */
void WeaselRpcSrv_WsrReceive(PWEASEL_CONN pConn, unsigned char buf[], unsigned long * pcb) {
    WeaselServerConn * c = (WeaselServerConn *)pConn;
    if (!c || !buf || !pcb) RpcRaiseException(RPC_S_INVALID_ARG);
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
    int closed = c->closed;
    LeaveCriticalSection(&c->lock);
    *pcb = n;
    if (closed && n == 0) RpcRaiseException(WEASEL_APP_CONNECTION_CLOSED);
}

void WeaselRpcSrv_WsrQueryServerPid(handle_t hBinding, unsigned long * pid) {
    (void)hBinding;
    *pid = (unsigned long)GetCurrentProcessId();
}

void WeaselRpcSrv_WsrPing(handle_t hBinding) { (void)hBinding; }

/* ---- Rust 服务端调用接口 ----------------------------------------------- */

/* 服务端 -> 客户端一帧：排入该连接的出站队列并唤醒阻塞中的 WsrReceive。 */
int weasel_rpc_push(unsigned long long server_conn, const unsigned char * data, unsigned long len) {
    WeaselServerConn * c = (WeaselServerConn *)(UINT_PTR)server_conn;
    if (!c || len == 0 || len > WEASEL_RPC_MAX_FRAME) return 1;
    EnterCriticalSection(&c->lock);
    if (!c->closed && c->queue) {
        if (c->count + len > c->capacity && !wring_grow(c, c->count + len))
            len = c->capacity - c->count;
        if (c->count + len <= c->capacity) {
            for (unsigned long i = 0; i < len; i++)
                c->queue[(c->head + i) % c->capacity] = data[i];
            c->head = (c->head + len) % c->capacity;
            c->count += len;
        }
        WakeConditionVariable(&c->ready);
    }
    int closed = c->closed || !c->queue;
    LeaveCriticalSection(&c->lock);
    return closed;
}

/* 服务端主动断开：只标记关闭并唤醒 Receive；内存释放归 rundown。 */
void weasel_rpc_close_conn(unsigned long long server_conn) {
    WeaselServerConn * c = (WeaselServerConn *)(UINT_PTR)server_conn;
    if (!c) return;
    EnterCriticalSection(&c->lock);
    c->closed = 1;
    WakeAllConditionVariable(&c->ready);
    LeaveCriticalSection(&c->lock);
}

int weasel_rpc_client_pid(unsigned long long server_conn) {
    WeaselServerConn * c = (WeaselServerConn *)(UINT_PTR)server_conn;
    return c ? (int)c->client_pid : 0;
}

/* 客户端可执行文件名（替代 GetNamedPipeClientProcessId + QueryFullProcessImageNameW）。 */
int weasel_rpc_client_executable(unsigned long long server_conn, unsigned short * exe_out,
                                 unsigned long cap) {
    WeaselServerConn * c = (WeaselServerConn *)(UINT_PTR)server_conn;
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

int weasel_rpc_test_cancel(void) { return (int)RpcServerTestCancel(NULL); }
