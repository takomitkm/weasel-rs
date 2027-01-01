/* weasel_rpc_client.c -- ncalrpc 客户端：字符串绑定 + Wcl* 存根的 SEH 安全封装。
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
#include <stdlib.h>
#include "weasel_rpc.h"

#ifndef WEASEL_APP_CONNECTION_CLOSED
#define WEASEL_APP_CONNECTION_CLOSED 0x80004004L
#endif

/* 客户端存根接口向量（weasel_rpc_c.c）。 */
extern RPC_IF_HANDLE WeaselRpc_v1_0_c_ifspec;
/* 注意：MIDL 存根的分配器（midl_user_* 与 MIDL_user_* 两种大小写拼写）统一在
 * weasel_rpc_server.c 中定义。两个 TU 链入同一静态库，客户端存根引用的分配器符号
 * 因此也得到解析，且不会出现重复定义。
 * 文档：https://learn.microsoft.com/en-us/windows/win32/rpc/server-stub-memory-management */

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
int weasel_rpc_bind(const unsigned short * endpoint, unsigned long long * binding_out) {
    RPC_WSTR string_binding = NULL;
    RPC_BINDING_HANDLE binding = NULL;
    RPC_STATUS st = RpcStringBindingComposeW(
        NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)endpoint, NULL, &string_binding);
    if (st != RPC_S_OK) return (int)st;
    __try {
        st = RpcBindingFromStringBindingW(string_binding, &binding);
        if (st == RPC_S_OK) {
            RPC_SECURITY_QOS qos;
            ZeroMemory(&qos, sizeof(qos));
            qos.Version = RPC_C_SECURITY_QOS_VERSION;
            qos.Capabilities = RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH;
            qos.IdentityTracking = RPC_C_QOS_IDENTITY_STATIC;
            qos.ImpersonationType = RPC_C_IMP_LEVEL_IDENTIFY;
            st = RpcBindingSetAuthInfoExW(
                binding, NULL, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_AUTHN_WINNT, NULL, RPC_C_AUTHZ_NONE, &qos);
        }
    } __except (GetExceptionCode() == EXCEPTION_RPC ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        st = (RPC_STATUS)GetExceptionCode();
    }
    RpcStringFreeW(&string_binding);
    if (st != RPC_S_OK) {
        if (binding) RpcBindingFree(&binding);
        return (int)st;
    }
    *binding_out = (unsigned long long)(UINT_PTR)binding;
    return 0;
}

void weasel_rpc_free_binding(unsigned long long binding) {
    if (binding) {
        RPC_BINDING_HANDLE h = (RPC_BINDING_HANDLE)(UINT_PTR)binding;
        RpcBindingFree(&h);
    }
}

/* 打开 context handle（服务端登记连接并按 endpoint 路由到 accept 队列）。 */
int weasel_rpc_open(unsigned long long binding, const unsigned short * endpoint,
                    unsigned long long * conn_out, unsigned int * server_pid_out) {
    RPC_STATUS st = RPC_S_OK;
    PWEASEL_CONN conn = NULL;
    unsigned long pid = 0;
    WRAP_RPC(WeaselRpc_WclOpen(
        (handle_t)(UINT_PTR)binding, (wchar_t (*)[256])endpoint, &conn));
    if (st == RPC_S_OK) {
        WRAP_RPC(WeaselRpc_WclQueryServerPid((handle_t)(UINT_PTR)binding, &pid));
    }
    if (st != RPC_S_OK) return (int)st;
    *conn_out = (unsigned long long)(UINT_PTR)conn;
    *server_pid_out = pid;
    return 0;
}

int weasel_rpc_close(unsigned long long conn) {
    RPC_STATUS st = RPC_S_OK;
    if (conn) {
        PWEASEL_CONN h = (PWEASEL_CONN)(UINT_PTR)conn;
        WRAP_RPC(WeaselRpc_WclClose(&h));
    }
    return (int)st;
}

/* 客户端 -> 服务端一帧。 */
int weasel_rpc_send(unsigned long long binding, unsigned long long conn,
                    const unsigned char * data, unsigned long len) {
    RPC_STATUS st;
    (void)binding;
    WRAP_RPC(WeaselRpc_WclSend((PWEASEL_CONN)(UINT_PTR)conn, len, (unsigned char *)data));
    return (int)st;
}

/* 阻塞取服务端推送（最长约 1 s 切片；EOF 时返回 WEASEL_APP_CONNECTION_CLOSED）。 */
int weasel_rpc_receive(unsigned long long binding, unsigned long long conn,
                       unsigned char * data, unsigned long * inout_len) {
    RPC_STATUS st;
    (void)binding;
    WRAP_RPC(WeaselRpc_WclReceive((PWEASEL_CONN)(UINT_PTR)conn, data, inout_len));
    return (int)st;
}

int weasel_rpc_ping(unsigned long long binding) {
    RPC_STATUS st;
    WRAP_RPC(WeaselRpc_WclPing((handle_t)(UINT_PTR)binding));
    return (int)st;
}
