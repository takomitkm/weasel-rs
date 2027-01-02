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
#include <stdio.h> /* fprintf(stderr) 诊断 */
#include <stdlib.h>
#include "weasel_rpc.h"
#include "weasel_rpc_trace.h"

/* QPC 读数与频率（基准/追踪用）：QueryPerformanceCounter 是系统级单调计数，
 * 同一台机器上跨进程、跨线程可比。 */
unsigned long long __stdcall weasel_rpc_qpc(void) {
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    return (unsigned long long)q.QuadPart;
}

unsigned long long __stdcall weasel_rpc_qpc_freq(void) {
    LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    return (unsigned long long)f.QuadPart;
}

/* MIDL 存根把 RPC 错误（NDR 边界校验、传输失败等）以 SEH 异常 0x80010105 抛出；
 * 部分 SDK 头把它定义为 EXCEPTION_RPC 宏，部分没有，因此用字面量并注释出处。
 * 该码对应 RPC_E_SERVERCALL_RETRYLATER 族（winerror.h），是 MIDL 存根异常的惯例码。 */
#define EXCEPTION_RPC 0x80010105L

/* MIDL 存根的分配器（midl_user_* / MIDL_user_*）统一在 weasel_rpc_server.c 定义；
 * 两个 TU 链入同一静态库，客户端存根引用的分配器符号因此也解析，且不重复定义。 */

/* 捕获 MIDL 存根的 SEH 异常（NDR 校验 RPC_X_* / 传输失败）转成整数 RPC_STATUS。
 * 服务端 manager 的授权/EOF 走 [out] 参数，不经此路径。
 *
 * 关键：NDR/MIDL 失败是用 `RpcRaiseException(status)` 抛的，**异常码就是那个 RPC 状态
 * 本身**（小整数；例 0x6EF=1775 RPC_X_SS_IN_NULL_CONTEXT、0x6BA=1722
 * RPC_S_SERVER_UNAVAILABLE），另有 0x80010105 一族。2027-01-02 CI 实证：只匹配
 * EXCEPTION_RPC 会让其它 RPC 状态异常**逃逸**，未处理异常使整个进程以该状态码终止
 * （表现为测试进程 exit code 1775/1722），既拿不到调用级状态也把失败原因误判为
 * "binding 线程不安全"。真 SEH 码高 3 位必为 0x4/0x8/0xC，故 ≤0xFFFF 的判据不会
 * 误接访问违例等真实异常。
 * 文档：https://learn.microsoft.com/en-us/windows/win32/rpc/rpc-and-ole-dce-1999-constants */
#define IS_RPC_EXCEPTION(code)                                                   \
    ((code) == EXCEPTION_RPC || ((code) >= 0x00000000L && (code) <= 0x0000FFFFL))

#define WRAP_RPC(expr) do {                                                       \
    __try { (expr); st = RPC_S_OK; }                                              \
    __except (IS_RPC_EXCEPTION(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER     \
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
    } __except (IS_RPC_EXCEPTION(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        st = (RPC_STATUS)GetExceptionCode();
    }
    RpcStringFreeW(&string_binding);
    if (st != RPC_S_OK) {
        fprintf(stderr, "[weasel-rpc] client bind st=%d\n", (int)st);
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
    if (st != RPC_S_OK || open_status != 0)
        fprintf(stderr, "[weasel-rpc] client WclOpen st=%d open_status=%lu\n", (int)st, open_status);
    if (st != RPC_S_OK) return (int)st;
    if (open_status != 0) {
        /* 授权被拒：服务端不会登记连接，客户端不持有效句柄，无需 Close。 */
        *open_status_out = open_status;
        return 0;
    }
    WRAP_RPC(WclQueryServerPid((handle_t)(UINT_PTR)binding, &pid));
    if (st != RPC_S_OK) {
        fprintf(stderr, "[weasel-rpc] client WclQueryServerPid st=%d\n", (int)st);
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

/* 客户端 -> 服务端一帧（走数据向句柄）。
 * 追踪 T0：Client 调用 WclSend 前（env WEASEL_RPC_TRACE 时打印 QPC）。 */
int __stdcall weasel_rpc_send(unsigned long long binding, unsigned long long conn_data, const unsigned char * data, unsigned long len) {
    RPC_STATUS st;
    weasel_trace_mark("T0");
    WRAP_RPC(WclSend((handle_t)(UINT_PTR)binding, (PWEASEL_CONN)(UINT_PTR)conn_data, len, (unsigned char *)data));
    if (st != RPC_S_OK) fprintf(stderr, "[weasel-rpc] client WclSend st=%d\n", (int)st);
    return (int)st;
}

/* 从通知向句柄取服务端推送（同步，阻塞在服务端 ≤ WEASEL_RPC_POLL_MS 切片）。
 * 返回 0 且 *eof==1 表示连接结束；返回 0 且 *eof==0 时 *inout_len 为可用字节数
 * （0 = 切片内无数据，调用方应继续轮询）。 */
int __stdcall weasel_rpc_receive(unsigned long long binding, unsigned long long conn_notify,
                       unsigned char * data, unsigned long * inout_len, unsigned long * eof_out) {
    RPC_STATUS st;
    *eof_out = 0;
    WRAP_RPC(WclReceive((handle_t)(UINT_PTR)binding, (PWEASEL_CONN)(UINT_PTR)conn_notify,
                        data, inout_len, eof_out));
    if (st != RPC_S_OK) fprintf(stderr, "[weasel-rpc] client WclReceive st=%d\n", (int)st);
    return (int)st;
}

int __stdcall weasel_rpc_ping(unsigned long long binding) {
    RPC_STATUS st;
    WRAP_RPC(WclPing((handle_t)(UINT_PTR)binding));
    return (int)st;
}
