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


def run_pair(exe: str, transport: str, scenario: str, frames: int, size: int,
             run_id: int) -> dict:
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
    else:  # connect
        server_args = [exe, "server", endpoint]
        client_args = [exe, "connect", endpoint, str(frames)]

    server = subprocess.Popen(
        server_args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", creationflags=CREATION)
    result: dict = {"transport": transport, "scenario": scenario,
                    "frames": frames, "size": size, "error": None}
    try:
        client = subprocess.run(
            client_args, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=CLIENT_TIMEOUT_S, creationflags=CREATION)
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
        result["error"] = f"client timeout: {exc}"
    finally:
        server.kill()
        try:
            server_out = server.communicate(timeout=10)[0]
        except subprocess.TimeoutExpired:
            server_out = ""
    if scenario == "push":
        _, totals, _ = parse_output(server_out or "")
        if "pushsend" in totals:
            result["totals"]["pushsend"] = totals["pushsend"]
    # 客户端失败时把服务端 stderr 尾部一并带出（含 [weasel-rpc] deny(...) 行），
    # 否则一个笼统的 rc=5 无法区分是 call_identity 失败还是 SID 白名单拒绝。
    if result["error"] and server_out:
        deny = [ln for ln in server_out.splitlines() if "weasel-rpc" in ln]
        tail = (deny[-4:] or server_out.strip().splitlines()[-4:])
        result["error"] += " | server: " + " ;; ".join(t.strip() for t in tail)
    return result


def med(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--np-exe", required=True, type=Path)
    parser.add_argument("--rpc-exe", required=True, type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--out", type=Path, default=Path("bench-results"))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    exes = {"np": str(args.np_exe), "rpc": str(args.rpc_exe)}
    runs: list[dict] = []
    run_id = 0
    for round_index in range(args.rounds):
        order = ["np", "rpc"] if round_index % 2 == 0 else ["rpc", "np"]
        for scenario, frames, size in SCENARIOS:
            for transport in order:
                run_id += 1
                record = run_pair(exes[transport], transport, scenario,
                                  frames, size, run_id)
                record["round"] = round_index
                record["warmup"] = round_index == 0
                runs.append(record)
                status = record["error"] or "ok"
                print(f"round {round_index} {transport:3} "
                      f"{scenario}-{size}x{frames}: {status}",
                      flush=True)

    (args.out / "results.json").write_text(
        json.dumps(runs, indent=1), encoding="utf-8")

    # 汇总（丢热身轮、丢报错样本）
    good = [r for r in runs if not r["warmup"] and not r["error"]]
    lines: list[str] = ["# Named Pipe vs ncalrpc（GHA windows-2022，交替插测）", ""]
    lines.append("| 场景 | 帧大小 | 指标 | np | ncalrpc | rpc/np |")
    lines.append("|---|---|---|---|---|---|")
    for scenario, frames, size in SCENARIOS:
        row: dict[str, str] = {}
        for transport in ("np", "rpc"):
            sel = [r for r in good if r["transport"] == transport
                   and r["scenario"] == scenario and r["size"] == size]
            if not sel:
                row[transport] = "n/a"
                continue
            if scenario in ("rtt", "connect"):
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
        metric = "往返时延" if scenario in ("rtt", "connect") else "吞吐"
        label = "4 B" if scenario == "connect" else f"{size} B"
        lines.append(f"| {scenario} ({metric}) | {label} | | "
                     f"{row['np']} | {row['rpc']} | {ratio} |")
    errors = [r for r in runs if r["error"]]
    if errors:
        lines.append("")
        lines.append(f"失败样本 {len(errors)} 条（详见 results.json）。")
    (args.out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
