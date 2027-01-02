/* weasel_rpc_trace.h -- 基准追踪用 QPC 时间戳（env WEASEL_RPC_TRACE 非空且非 "0" 时启用）。
 *
 * 输出：stderr 一行 `TRACE <tag> <qpc>`；QPC = QueryPerformanceCounter 计数。
 * 同一台机器上 QPC 跨进程、跨线程可直接比较大小（用 QueryPerformanceFrequency 换算微秒）。
 * bench/trace_rtt.py 收集客户端与服务端的 stderr，按 qpc 排序拼出 T0..T8 时间线。
 * 未启用时只有一次 getenv 缓存查询，热路径不产生任何输出。
 */
#ifndef WEASEL_RPC_TRACE_H
#define WEASEL_RPC_TRACE_H

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static int weasel_trace_enabled(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *v = getenv("WEASEL_RPC_TRACE");
        cached = (v && *v && *v != '0') ? 1 : 0;
    }
    return cached;
}

static void weasel_trace_mark(const char *tag) {
    LARGE_INTEGER q;
    if (!weasel_trace_enabled()) return;
    QueryPerformanceCounter(&q);
    fprintf(stderr, "TRACE %s %lld\n", tag, (long long)q.QuadPart);
}

#endif
