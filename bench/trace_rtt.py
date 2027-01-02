# -*- coding: utf-8 -*-
"""QPC 时间戳追踪：在完整 rtt 路径上收集 T0..T8（+ B0/B1）并输出逐段耗时。

用法：
    python bench/trace_rtt.py --exe target/release/weasel-transport-bench.exe \\
        [--iterations 6] [--size 16] [--out bench-trace]

被测两端（服务端与客户端）都以 WEASEL_RPC_TRACE=1 启动；weasel-common 的 C/Rust 各层在
关键节点往 stderr 打 `TRACE <tag> <qpc>`（见 weasel_rpc_trace.h / ncalrpc.rs trace_mark）。
QPC（QueryPerformanceCounter）是系统级单调计数，同一台机器上跨进程可直接比较；
用 `qpcfreq` 子命令取频率换算微秒。脚本把两端 trace 合并、按 qpc 排序，再按「B0…B1」
分轮（每轮一次 ping 往返），输出各段中位耗时与一轮原始时间线。

标签（一轮 = 一次 Ping 请求的完整往返）：
    B0  bench: 即将 client.request(...)            B1  bench: request 返回（整次 rtt 样本）
    T0  Client 调用 WclSend 前                      T1  Server 进入 WsrSend
    T2  Server 把帧放进 tokio channel（try_send）   T3  tokio 读任务拿到该帧
    T4  WsrPush 开始（服务端写响应）                T5  WakeConditionVariable 已发出
    T6  WsrReceive 带数据返回（Server RPC 返回）     T7  Client WclReceive 返回
    T8  Client blocking_send 完成
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

CREATION = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0

TAGS = ["B0", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "B1"]
SEGMENTS = [("B0", "T0"), ("T0", "T1"), ("T1", "T2"), ("T2", "T3"), ("T3", "T4"),
            ("T4", "T5"), ("T5", "T6"), ("T6", "T7"), ("T7", "T8"), ("T8", "B1"),
            ("B0", "B1")]


def drain(stream, sink: list[str]) -> None:
    try:
        for line in stream:
            sink.append(line)
    except (ValueError, OSError):
        pass


def parse_trace(lines: list[str]) -> list[tuple[int, str]]:
    """把 `TRACE <tag> <qpc>` 行解析为 (qpc, tag) 列表。"""
    events: list[tuple[int, str]] = []
    for line in lines:
        parts = line.strip().split()
        if len(parts) == 3 and parts[0] == "TRACE" and parts[1] in TAGS:
            try:
                events.append((int(parts[2]), parts[1]))
            except ValueError:
                pass
    return events


def split_rounds(events: list[tuple[int, str]]) -> list[dict[str, int]]:
    """按 B0 边界切分：每个 B0 到下一个 B0 之间算一轮；同 tag 取第一次出现。"""
    events = sorted(events)
    rounds: list[dict[str, int]] = []
    current: dict[str, int] | None = None
    for qpc, tag in events:
        if tag == "B0":
            current = {"B0": qpc}
            rounds.append(current)
            continue
        if current is not None and tag not in current:
            current[tag] = qpc
    return [r for r in rounds if "B1" in r]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--iterations", type=int, default=6)
    parser.add_argument("--size", type=int, default=16)
    parser.add_argument("--out", type=Path, default=Path("bench-trace"))
    parser.add_argument("--client-timeout", type=float, default=60.0)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    exe = str(args.exe)

    freq = int(subprocess.run([exe, "qpcfreq"], capture_output=True, text=True,
                              timeout=30).stdout.strip())
    endpoint = f"wtrace{int(time.time() * 1000) % 1000000}{args.size}"
    env = dict(os.environ)
    env["WEASEL_RPC_TRACE"] = "1"

    server = subprocess.Popen([exe, "server", endpoint], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                              errors="replace", env=env, creationflags=CREATION)
    server_lines: list[str] = []
    drain_thread = threading.Thread(target=drain, args=(server.stdout, server_lines),
                                    daemon=True)
    drain_thread.start()
    client_out = client_err = ""
    try:
        client = subprocess.run([exe, "rtt", endpoint, str(args.iterations), str(args.size)],
                                capture_output=True, text=True, encoding="utf-8",
                                errors="replace", timeout=args.client_timeout,
                                env=env, creationflags=CREATION)
        client_out, client_err = client.stdout, client.stderr
    finally:
        server.kill()
        drain_thread.join(timeout=10)
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass

    client_lines = client_err.splitlines() + client_out.splitlines()
    events = parse_trace(client_lines) + parse_trace(server_lines)
    rounds = split_rounds(events)
    summary_line = next((ln for ln in client_out.splitlines() if ln.startswith("SUMMARY rtt")), "")

    def us(delta: int) -> float:
        return delta * 1e6 / freq

    lines: list[str] = ["# QPC trace（完整 rtt 路径，T0..T8 + B0/B1）", ""]
    lines.append(f"endpoint={endpoint} size={args.size}B iterations={args.iterations} "
                 f"qpc_freq={freq} 完整轮数={len(rounds)}")
    if summary_line:
        lines.append(f"客户端自报: {summary_line}")
    lines.append("")
    lines.append("| 段 | 中位 µs | 最小 µs | 最大 µs |")
    lines.append("|---|---|---|---|")
    segments_us: dict[str, list[float]] = {f"{a}→{b}": [] for a, b in SEGMENTS}
    for rnd in rounds:
        for a, b in SEGMENTS:
            if a in rnd and b in rnd and rnd[b] >= rnd[a]:
                segments_us[f"{a}→{b}"].append(us(rnd[b] - rnd[a]))
    for name, values in segments_us.items():
        if values:
            lines.append(f"| {name} | {statistics.median(values):.1f} | "
                         f"{min(values):.1f} | {max(values):.1f} |")
    if rounds:
        last = rounds[-1]
        lines.append("")
        lines.append("最后一轮原始时间线（相对 B0，µs）：")
        base = last["B0"]
        lines.append(" | ".join(f"{t}={us(last[t] - base):.1f}" for t in TAGS if t in last))
    text = "\n".join(lines) + "\n"
    (args.out / "trace.md").write_text(text, encoding="utf-8")
    (args.out / "trace.json").write_text(json.dumps(
        {"qpc_freq": freq, "rounds": rounds,
         "segments_us": segments_us}, indent=1), encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
