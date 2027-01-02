/* weasel_rpc_client.c -- ncalrpc 客户端：字符串绑定 + Wcl* 存根的 SEH 安全封装。
 *
 * 每条连接持有两个 context handle：conn_data（Send/Close）与 conn_notify（Receive 长轮询）。
 * 分开是为了让 Receive 的 1 s 轮询不队头阻塞按键 Send（[context_handle] 默认按句柄串行化）。
 * 授权结果经 WsrOpen 的 [out] status、EOF 经 WsrReceive 的 [out] closed 返回；本层只把
 * NDR 边界/传输异常（EXCEPTION_RPC）转成整数状态。
 *
 * 文档：
 * - RpcStringBindingComposeW / RpcBindingFromStringBindingW / RpcBindingSetAuthInfoExW：
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcstringbindingcomposew
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcbindingfromstringbindingw
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcbindingsetauthinfoexw
 * - ncalrpc 仅支持 WINNT 认证并强制 PKT_PRIVACY：
 *   https://learn.microsoft.com/en-us/windows/win32/rpc/authentication-level-constants
 * - 同步超时 API（RpcMgmtSetComTimeout / RPC_C_OPT_CALL_TIMEOUT）对 ncalrpc 无效，
 *   有界等待通过服务端 WsrReceive 的 1 s 切片轮询实现：
 *   https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcmgmtsetcomtimeout
 */

#define UNICODE
#define _UNICODE
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0603
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcdce.h>
#include <rpcasync.h> /* RPC_ASYNC_STATE + RpcAsync* */
#include <stdio.h> /* fprintf(stderr) 诊断 */
#include <stdlib.h>
#include "weasel_rpc.h"

/* MIDL 存根把 RPC 错误（NDR 边界校验、传输失败等）以 SEH 异常 0x80010105 抛出；
 * 部分 SDK 头把它定义为 EXCEPTION_RPC 宏，部分没有，因此用字面量并注释出处。
 * 该码对应 RPC_E_SERVERCALL_RETRYLATER 族（winerror.h），是 MIDL 存根异常的惯例码。 */
#define EXCEPTION_RPC 0x80010105L

/* MIDL 存根的分配器（midl_user_* / MIDL_user_*）统一在 weasel_rpc_server.c 定义；
 * 两个 TU 链入同一静态库，客户端存根引用的分配器符号因此也解析，且不重复定义。 */

/* 捕获 MIDL 存根的 SEH 异常（NDR 校验 RPC_X_* / 传输失败）转成整数 RPC_STATUS。
 * 服务端 manager 的授权/EOF 走 [out] 参数，不经此路径。 */
#define WRAP_RPC(expr) do {                                                       \
    __try { (expr); st = RPC_S_OK; }                                              \
    __except (GetExceptionCode() == EXCEPTION_RPC ? EXCEPTION_EXECUTE_HANDLER     \
              : EXCEPTION_CONTINUE_SEARCH) {                                      \
        st = (RPC_STATUS)GetExceptionCode();                                      \
    }                                                                             \
} while (0)

/* 建立绑定：ncalrpc:[endpoint] + WINNT/PKT_PRIVACY + 互认证请求。
 * 说明：ncalrpc 的互认证是账户级（同一用户的伪装服务端无法区分，见 ncalrpc.rs 文档），
 * 服务端真实身份仍由上层 owner-token 协议核验。 */
int __stdcall weasel_rpc_bind(const unsigned short * endpoint, unsigned long long * binding_out) {
    RPC_WSTR string_binding = NULL;
    RPC_BINDING_HANDLE binding = NULL;
    RPC_STATUS st = RpcStringBindingComposeW(
        NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)endpoint, NULL, &string_binding);
    if (st != RPC_S_OK) return (int)st;
    __try {
        st = RpcBindingFromStringBindingW(string_binding, &binding);
        if (st == RPC_S_OK) {
            /* QoS 与已跑通的 C PoC 完全一致（poc-ref/client_lib.cpp，CI 实测可连）：
             * DEFAULT + DYNAMIC + IMPERSONATE，ServerPrincName 传空串而非 NULL。
             * 之前写 MUTUAL_AUTH + STATIC + IDENTIFY + NULL 会让所有连接以
             * ERROR_INVALID_PARAMETER(87) 失败：ncalrpc 是本地协议序列，服务端没有
             * 可验证主体，强制互认证不成立；而 IDENTIFY 又低于服务端
             * RpcImpersonateClient 所需的模拟级别。
             * 文档：https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcbindingsetauthinfoexw
             *       https://learn.microsoft.com/en-us/windows/win32/rpc/protocol-sequence-constants */
            RPC_SECURITY_QOS qos;
            ZeroMemory(&qos, sizeof(qos));
            qos.Version = RPC_C_SECURITY_QOS_VERSION;
            qos.Capabilities = RPC_C_QOS_CAPABILITIES_DEFAULT;
            qos.IdentityTracking = RPC_C_QOS_IDENTITY_DYNAMIC;
            qos.ImpersonationType = RPC_C_IMP_LEVEL_IMPERSONATE;
            st = RpcBindingSetAuthInfoExW(
                binding, (RPC_WSTR)L"", RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_AUTHN_WINNT, NULL, RPC_C_AUTHZ_NONE, &qos);
        }
    } __except (GetExceptionCode() == EXCEPTION_RPC ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        st = (RPC_STATUS)GetExceptionCode();
    }
    RpcStringFreeW(&string_binding);
    fprintf(stderr, "[weasel-rpc] client bind st=%d\n", (int)st);
    if (st != RPC_S_OK) {
        if (binding) RpcBindingFree(&binding);
        return (int)st;
    }
    *binding_out = (unsigned long long)(UINT_PTR)binding;
    return 0;
}

void __stdcall weasel_rpc_free_binding(unsigned long long binding) {
    if (binding) {
        RPC_BINDING_HANDLE h = (RPC_BINDING_HANDLE)(UINT_PTR)binding;
        RpcBindingFree(&h);
    }
}

/* 打开连接（返回两个句柄的整数值 + 服务端自报 PID）。
 * open_status 输出服务端授权结果（0 成功）；返回值为 RPC 传输层状态。 */
int __stdcall weasel_rpc_open(unsigned long long binding, const unsigned short * endpoint,
                    unsigned long long * conn_data_out, unsigned long long * conn_notify_out,
                    unsigned int * server_pid_out, unsigned long * open_status_out) {
    RPC_STATUS st = RPC_S_OK;
    PWEASEL_CONN data = NULL, notify = NULL;
    unsigned long open_status = 0, pid = 0;
    WRAP_RPC(WclOpen((handle_t)(UINT_PTR)binding, (wchar_t (*)[256])endpoint,
                               &data, &notify, &open_status));
    fprintf(stderr, "[weasel-rpc] client WclOpen st=%d open_status=%lu\n", (int)st, open_status);
    if (st != RPC_S_OK) return (int)st;
    if (open_status != 0) {
        /* 授权被拒：服务端不会登记连接，客户端不持有效句柄，无需 Close。 */
        *open_status_out = open_status;
        return 0;
    }
    WRAP_RPC(WclQueryServerPid((handle_t)(UINT_PTR)binding, &pid));
    fprintf(stderr, "[weasel-rpc] client WclQueryServerPid st=%d\n", (int)st);
    if (st != RPC_S_OK) {
        /* 传输失败：句柄可能已在服务端失效，尽力关闭两个句柄（都需显式 binding）。 */
        PWEASEL_CONN d = data, n = notify;
        WclClose((handle_t)(UINT_PTR)binding, &d);
        WclClose((handle_t)(UINT_PTR)binding, &n);
        return (int)st;
    }
    *conn_data_out = (unsigned long long)(UINT_PTR)data;
    *conn_notify_out = (unsigned long long)(UINT_PTR)notify;
    *server_pid_out = pid;
    *open_status_out = 0;
    return 0;
}

/* 关闭一个句柄（对 data / notify 各调用一次）。binding 必传：context-handle 过程
 * 若省略 handle_t，MIDL 存根用未设置的隐式句柄 → 服务端 RPC_X_SS_IN_NULL_CONTEXT。 */
int __stdcall weasel_rpc_close(unsigned long long binding, unsigned long long conn) {
    RPC_STATUS st = RPC_S_OK;
    if (conn) {
        PWEASEL_CONN h = (PWEASEL_CONN)(UINT_PTR)conn;
        WRAP_RPC(WclClose((handle_t)(UINT_PTR)binding, &h));
    }
    return (int)st;
}

/* 客户端 -> 服务端一帧（走数据向句柄）。 */
int __stdcall weasel_rpc_send(unsigned long long binding, unsigned long long conn_data, const unsigned char * data, unsigned long len) {
    RPC_STATUS st;
    WRAP_RPC(WclSend((handle_t)(UINT_PTR)binding, (PWEASEL_CONN)(UINT_PTR)conn_data, len, (unsigned char *)data));
    if (st != RPC_S_OK) fprintf(stderr, "[weasel-rpc] client WclSend st=%d\n", (int)st);
    return (int)st;
}

/* 异步 Receive（[async] WclReceive，见 weasel_rpc.acf）。拆成 begin / wait / cancel，
 * 使 reader 连接线程能在异步 Receive 挂起期间在同一 binding 上继续同步 Send
 * （MS async 示例明确演示：异步调用 pending 时可在同一 if handle 上同步调用）。
 * [out] 参数（buf/inout_len/eof_out）必须在 begin 到 wait 期间保持有效——由 Rust 调用方持有。
 * 文档：https://learn.microsoft.com/en-us/windows/win32/rpc/making-the-asynchronous-call
 *       https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcasynccompletecall */

/* 发起一次异步 Receive。成功返回 0 并通过 *state_out 交出异步状态句柄；
 * 非 0 表示未能发起（调用方无需 wait/cancel）。 */
int __stdcall weasel_rpc_receive_begin(unsigned long long binding, unsigned long long conn_notify,
                       unsigned char * data, unsigned long * inout_len, unsigned long * eof_out,
                       unsigned long long * state_out) {
    *state_out = 0;
    RPC_ASYNC_STATE * st = (RPC_ASYNC_STATE *)malloc(sizeof(RPC_ASYNC_STATE));
    if (!st) return (int)RPC_S_NOT_ENOUGH_MEMORY;
    RPC_STATUS rs = RpcAsyncInitializeHandle(st, sizeof(RPC_ASYNC_STATE));
    if (rs != RPC_S_OK) { free(st); return (int)rs; }
    st->NotificationType = RpcNotificationTypeEvent;
    st->u.hEvent = CreateEventW(NULL, FALSE, FALSE, NULL); /* auto-reset */
    if (st->u.hEvent == NULL) { free(st); return (int)RPC_S_ERROR; }
    *state_out = (unsigned long long)(UINT_PTR)st;
    RPC_STATUS stt = RPC_S_OK;
    __try {
        /* [async] 生成的存根首参为 RPC_ASYNC_STATE*；调用立即返回（RPC_S_Synchronous 或异步）。 */
        WclReceive(st, (handle_t)(UINT_PTR)binding, (PWEASEL_CONN)(UINT_PTR)conn_notify,
                   data, inout_len, eof_out);
    } __except (GetExceptionCode() == EXCEPTION_RPC ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        stt = (RPC_STATUS)GetExceptionCode();
    }
    if (stt != RPC_S_OK) {
        /* 发起阶段即异常：不会有后续完成，直接回收，调用方无需 wait/cancel。 */
        CloseHandle(st->u.hEvent);
        free(st);
        *state_out = 0;
        return (int)stt;
    }
    return 0;
}

/* 取出 Receive 句柄的事件，供 WaitForMultipleObjects 与「有写要发」事件一起等待。 */
unsigned long long __stdcall weasel_rpc_receive_event(unsigned long long state_ll) {
    RPC_ASYNC_STATE * st = (RPC_ASYNC_STATE *)(UINT_PTR)state_ll;
    return st ? (unsigned long long)(UINT_PTR)st->u.hEvent : 0;
}

/* 等待发起的异步 Receive 完成并回收其 [out] 结果。返回原调用的 RPC 状态
 * （0 = 成功；此时 *inout_len/*eof_out 已由 RpcAsyncCompleteCall 填好）。 */
int __stdcall weasel_rpc_receive_wait(unsigned long long state_ll) {
    RPC_ASYNC_STATE * st = (RPC_ASYNC_STATE *)(UINT_PTR)state_ll;
    if (!st) return (int)RPC_S_INVALID_ASYNC_HANDLE;
    RPC_STATUS reply = RPC_S_OK;
    RPC_STATUS rs = RpcAsyncCompleteCall(st, &reply);
    if (rs != RPC_S_OK) reply = rs; /* 完成本身失败（含取消）用其状态 */
    return (int)reply;
}

/* 取消一次挂起的异步 Receive（用于关闭/唤醒），随后完成并释放句柄。 */
void __stdcall weasel_rpc_receive_cancel(unsigned long long state_ll) {
    RPC_ASYNC_STATE * st = (RPC_ASYNC_STATE *)(UINT_PTR)state_ll;
    if (!st) return;
    RpcAsyncCancelCall(st, TRUE);
    RPC_STATUS reply = RPC_S_OK;
    RpcAsyncCompleteCall(st, &reply); /* 释放存根内部状态 */
    if (st->u.hEvent) CloseHandle(st->u.hEvent);
    free(st);
}

int __stdcall weasel_rpc_ping(unsigned long long binding) {
    RPC_STATUS st;
    WRAP_RPC(WclPing((handle_t)(UINT_PTR)binding));
    return (int)st;
}

/* 事件/等待包装：把连接线程的双等待（异步 Receive 事件 + 「有写要发」事件 + 关闭事件）
 * 留在 C 侧，Rust 不必引 windows crate。返回句柄以 unsigned long long 交出。 */
unsigned long long __stdcall weasel_rpc_event_new(int manual_reset) {
    HANDLE h = CreateEventW(NULL, manual_reset ? TRUE : FALSE, FALSE, NULL);
    return (unsigned long long)(UINT_PTR)h;
}

void __stdcall weasel_rpc_event_set(unsigned long long handle) {
    if (handle) SetEvent((HANDLE)(UINT_PTR)handle);
}

void __stdcall weasel_rpc_event_reset(unsigned long long handle) {
    if (handle) ResetEvent((HANDLE)(UINT_PTR)handle);
}

void __stdcall weasel_rpc_event_close(unsigned long long handle) {
    if (handle) CloseHandle((HANDLE)(UINT_PTR)handle);
}

/* 等待一组事件（wait_all=0 即任一到）。返回 0..n-1 = 命中的下标；
 * -1 = 超时；-2 = 错误。ms 为 INFINITE 时传 0xFFFFFFFF。 */
int __stdcall weasel_rpc_wait(unsigned long long * handles, int count, int wait_all,
                              unsigned long ms) {
    HANDLE arr[MAXIMUM_WAIT_OBJECTS];
    if (count <= 0 || count > MAXIMUM_WAIT_OBJECTS) return -2;
    for (int i = 0; i < count; i++) arr[i] = (HANDLE)(UINT_PTR)handles[i];
    DWORD r = WaitForMultipleObjects((DWORD)count, arr, wait_all ? TRUE : FALSE, ms);
    if (r >= WAIT_OBJECT_0 && r < WAIT_OBJECT_0 + (DWORD)count) return (int)(r - WAIT_OBJECT_0);
    if (r == WAIT_TIMEOUT) return -1;
    return -2;
}
