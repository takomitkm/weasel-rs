# -*- coding: utf-8 -*-
"""传输层 A/B 基准驱动：同一台机器上交替插测 np 与 ncalrpc 两个 bench 二进制。

用法：
    python bench/run_bench.py --np-exe <np.exe> --rpc-exe <rpc.exe> \
        [--rounds 5] [--out bench-results]

每个样本 = 起一个服务端进程 + 跑一个客户端进程（对齐生产：跨进程传输）。
两个传输逐轮交替（A/B/A/B…）以抵消 runner 漂移；第 0 轮为热身丢弃。
结果写 results.json + summary.md（GHA step summary 直接可用）。
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

# Windows 控制台默认 cp1252，print 中文（summary 表格）会 UnicodeEncodeError。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

CREATION = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0

# (scenario, frames/iterations, payload_size_bytes)
SCENARIOS: list[tuple[str, int, int]] = [
    ("rtt", 400, 16),
    ("rtt", 400, 256),
    ("rtt", 300, 4096),
    ("rtt", 150, 65536),
    ("bulk", 2000, 64),
    ("bulk", 1000, 4096),
    ("bulk", 400, 65536),
    ("bulk", 120, 262144),
    ("push", 2000, 64),
    ("push", 1000, 4096),
    ("push", 400, 65536),
    ("push", 120, 262144),
    ("connect", 200, 4),
]

# 隔离基准（仅 ncalrpc 变体实现，用于拆解 465 µs 的构成；np 侧没有对应 mode）。
# - noop_rpc      : 裸 WclPing 循环（RPC Runtime + Stub + 本地传输的基础成本）
# - raw_wclsend   : 裸 WclSend 循环，不经 tokio 客户端（RPC + 服务端 manager/入站）
# - rtt:16        : 完整产品路径（tokio 客户端 + 应答往返），作对照
ISOLATION_SCENARIOS: list[tuple[str, int, int]] = [
    ("noop_rpc", 2000, 0),
    ("raw_wclsend", 1000, 64),
    ("raw_wclsend", 500, 4096),
    ("rtt", 400, 16),
]

CLIENT_TIMEOUT_S = 300.0
SERVER_TIMEOUT_S = 60.0


def parse_output(text: str) -> tuple[dict[str, list[float]], dict[str, float], int]:
    """返回 ({scenario: [每样本µs]}, {scenario: 总耗时µs}, lagged)。"""
    samples: dict[str, list[float]] = {}
    totals: dict[str, float] = {}
    lagged = 0
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "S" and len(parts) == 5:
            samples.setdefault(parts[1], []).append(float(parts[4]))
        elif parts[0] == "SUMMARY" and len(parts) >= 5:
            totals[parts[1]] = float(parts[-1])
        elif parts[0] == "LAGGED" and len(parts) == 2:
            lagged += int(parts[1])
    return samples, totals, lagged


def _drain_stream(stream, sink: list[str]) -> None:
    """持续把子进程输出读进 sink —— 不排空的话 Windows 管道写满会把子进程阻塞。"""
    if stream is None:
        return
    try:
        for line in stream:
            sink.append(line)
    except (ValueError, OSError):
        pass


def run_pair(exe: str, transport: str, scenario: str, frames: int, size: int,
             run_id: int, client_timeout: float = CLIENT_TIMEOUT_S) -> dict:
    """一次测量：起服务端、跑客户端、回收双方输出。"""
    if transport == "rpc":
        endpoint = f"wb{run_id}"
    else:
        endpoint = f"\\\\.\\pipe\\wb{run_id}"

    if scenario == "push":
        server_args = [exe, "pushserver", endpoint, str(frames), str(size)]
        client_args = [exe, "pushclient", endpoint, str(frames), str(size)]
    elif scenario == "rtt":
        server_args = [exe, "server", endpoint]
        client_args = [exe, "rtt", endpoint, str(frames), str(size)]
    elif scenario == "bulk":
        server_args = [exe, "server", endpoint]
        client_args = [exe, "bulk", endpoint, str(frames), str(size)]
    elif scenario == "noop_rpc":
        server_args = [exe, "noopserver", endpoint]
        client_args = [exe, "noop", endpoint, str(frames)]
    elif scenario == "raw_wclsend":
        server_args = [exe, "server", endpoint]
        client_args = [exe, "rawsend", endpoint, str(frames), str(size)]
    else:  # connect
        server_args = [exe, "server", endpoint]
        client_args = [exe, "connect", endpoint, str(frames)]

    server = subprocess.Popen(
        server_args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", creationflags=CREATION)
    # 必须边跑边排空服务端输出：Windows 管道缓冲区很小，服务端若往 stderr 写得比缓冲多
    # 就会阻塞在写上（曾实测把 RPC 工作线程卡死、客户端 Receive 等不到返回）。
    server_lines: list[str] = []
    drain = threading.Thread(
        target=_drain_stream, args=(server.stdout, server_lines), daemon=True)
    drain.start()
    result: dict = {"transport": transport, "scenario": scenario,
                    "frames": frames, "size": size, "error": None,
                    "samples": {}, "totals": {}, "lagged": 0}
    try:
        client = subprocess.run(
            client_args, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=client_timeout, creationflags=CREATION)
        samples, totals, lagged = parse_output(client.stdout)
        result["samples"] = samples
        result["totals"] = totals
        result["lagged"] = lagged
        if client.returncode != 0:
            result["error"] = (
                f"client rc={client.returncode}: "
                f"{(client.stdout + client.stderr)[-400:]}")
        if scenario == "push" and lagged > 0:
            result["error"] = (result["error"] or "") + f" LAGGED={lagged}"
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, (bytes, bytearray)):
            out = out.decode("utf-8", errors="replace")
        if isinstance(err, (bytes, bytearray)):
            err = err.decode("utf-8", errors="replace")
        result["client_stdout_tail"] = out[-600:]
        result["client_stderr_tail"] = err[-1200:]
        client_tail = " ;; ".join(err.strip().splitlines()[-8:])
        result["error"] = f"client timeout: {exc} | client stderr: {client_tail}"
    finally:
        server.kill()
        drain.join(timeout=10)
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        server_out = "".join(server_lines)
    if scenario == "push":
        _, totals, _ = parse_output(server_out or "")
        if "pushsend" in totals:
            result["totals"]["pushsend"] = totals["pushsend"]
    # 客户端失败时把服务端 stderr 尾部一并带出（含 [weasel-rpc] deny(...) 行），
    # 否则一个笼统的 rc=5 无法区分是 call_identity 失败还是 SID 白名单拒绝。
    if result["error"] and server_out:
        deny = [ln for ln in server_out.splitlines() if "weasel-rpc" in ln]
        tail = (deny[-12:] or server_out.strip().splitlines()[-12:])
        result["error"] += " | server: " + " ;; ".join(t.strip() for t in tail)
    # 连接复用校验：ncalrpc 服务端每次成功 Open 会打一行 "on_open queued"（ncalrpc.rs）。
    # rtt/bulk/push/raw_wclsend 一条样本只应建立 1 条连接（connect 场景本身就在测连建）。
    if transport == "rpc" and scenario in ("rtt", "bulk", "push", "raw_wclsend"):
        connections = server_out.count("on_open queued")
        result["connections"] = connections
        if connections != 1:
            result["error"] = (
                (result["error"] or "")
                + f" expected exactly 1 connection (reuse), got {connections}")
    return result


def med(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--np-exe", required=True, type=Path)
    parser.add_argument("--rpc-exe", required=True, type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--out", type=Path, default=Path("bench-results"))
    # 诊断用：缩短单样本客户端超时（默认 300s）、只跑部分场景/传输，便于快速定位卡点。
    parser.add_argument("--client-timeout", type=float, default=CLIENT_TIMEOUT_S)
    parser.add_argument("--only", default="",
                        help="逗号分隔的场景过滤：rtt / rtt:16 / bulk / push:65536 / connect")
    parser.add_argument("--transports", default="np,rpc")
    parser.add_argument("--suite", choices=["ab", "isolation"], default="ab",
                        help="ab=完整 A/B 场景；isolation=仅 rpc 的隔离基准（noop/raw_wclsend/rtt）")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    allowed_transports = [t.strip() for t in args.transports.split(",") if t.strip()]
    only = [item.strip() for item in args.only.split(",") if item.strip()]

    def selected(scenario: str, size: int) -> bool:
        if not only:
            return True
        for item in only:
            name, _, value = item.partition(":")
            if name == scenario and (not value or int(value) == size):
                return True
        return False

    base_scenarios = ISOLATION_SCENARIOS if args.suite == "isolation" else SCENARIOS
    scenarios = [s for s in base_scenarios if selected(s[0], s[2])]

    exes = {"np": str(args.np_exe), "rpc": str(args.rpc_exe)}
    runs: list[dict] = []
    run_id = 0
    for round_index in range(args.rounds):
        order = ["np", "rpc"] if round_index % 2 == 0 else ["rpc", "np"]
        order = [t for t in order if t in allowed_transports]
        for scenario, frames, size in scenarios:
            for transport in order:
                run_id += 1
                t0 = time.monotonic()
                record = run_pair(exes[transport], transport, scenario,
                                  frames, size, run_id, args.client_timeout)
                elapsed = time.monotonic() - t0
                record["round"] = round_index
                record["warmup"] = round_index == 0
                runs.append(record)
                status = record["error"] or "ok"
                print(f"round {round_index} {transport:3} "
                      f"{scenario}-{size}x{frames}: {status} ({elapsed:.1f}s)",
                      flush=True)

    (args.out / "results.json").write_text(
        json.dumps(runs, indent=1), encoding="utf-8")

    # 汇总（丢热身轮、丢报错样本）。比值的统一口径是「耗时比 = ncalrpc 耗时 / np 耗时」：
    # 延迟行用中位数 µs，吞吐行用总耗时 µs；<1 表示 ncalrpc 更快。吞吐行同时展示速率
    # （f/s、MB/s，越高越快），速率比与耗时比互为倒数，表头写明以免误读。
    good = [r for r in runs if not r["warmup"] and not r["error"]]
    lines: list[str] = ["# Named Pipe vs ncalrpc（GHA windows-2022，交替插测）", ""]
    lines.append("| 场景 | 帧大小 | 指标 | np | ncalrpc | 耗时比 rpc/np |")
    lines.append("|---|---|---|---|---|---|")
    latency_scenarios = ("rtt", "connect", "noop_rpc", "raw_wclsend")
    metric_names = {"rtt": "往返时延", "connect": "连接往返", "noop_rpc": "noop 往返",
                    "raw_wclsend": "WclSend 单程"}
    for scenario, frames, size in scenarios:
        row: dict[str, str] = {}
        for transport in ("np", "rpc"):
            sel = [r for r in good if r["transport"] == transport
                   and r["scenario"] == scenario and r["size"] == size]
            if not sel:
                row[transport] = "n/a"
                continue
            if scenario in latency_scenarios:
                pooled: list[float] = []
                for r in sel:
                    pooled += r["samples"].get(scenario, [])
                value = med(pooled)
                row[transport] = f"{value:.1f} µs (med, n={len(pooled)})"
                row[transport + "_v"] = value
            else:
                totals = [r["totals"].get("pushrecv" if scenario == "push" else scenario)
                          for r in sel]
                totals = [t for t in totals if t]
                value = med(totals)
                rate = frames / (value / 1_000_000) if value else 0
                mbps = rate * size / (1 << 20)
                row[transport] = f"{value:.0f} µs → {rate:.0f} f/s ({mbps:.1f} MB/s)"
                row[transport + "_v"] = value
        ratio = "n/a"
        if row.get("np_v") and row.get("rpc_v"):
            ratio = f"{row['rpc_v'] / row['np_v']:.2f}"
        metric = metric_names.get(scenario, "吞吐")
        if scenario == "connect":
            label = "4 B"
        elif size == 0:
            label = "—"
        else:
            label = f"{size} B"
        lines.append(f"| {scenario} ({metric}) | {label} | | "
                     f"{row['np']} | {row['rpc']} | {ratio} |")
    lines.append("")
    lines.append("> 耗时比 rpc/np = ncalrpc 耗时 ÷ np 耗时（同口径：延迟行为中位 µs，"
                 "吞吐行为总耗时 µs；**<1 表示 ncalrpc 更快**，>1 表示 np 更快）。"
                 "吞吐行展示的速率（f/s、MB/s）越高越快，其速率比与耗时比互为倒数。")
    errors = [r for r in runs if r["error"]]
    if errors:
        lines.append("")
        lines.append(f"失败样本 {len(errors)} 条（详见 results.json）。")
    (args.out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
