#!/usr/bin/env python3
"""Automate repeated TLS 1.3 X25519 vs X25519MLKEM768 measurements on Windows.

The script starts one OpenSSL server per scenario, captures localhost traffic with
Dumpcap (Npcap), runs fresh OpenSSL client processes, and extracts handshake
message timestamps from the resulting PCAPNG using TShark.

No third-party Python packages are required.
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any


SCRIPT_PATH = Path(__file__).resolve()
PROJECT_ROOT = SCRIPT_PATH.parents[2]
DEFAULT_OPENSSL_WINDOWS = Path(
    r"C:\Program Files\OpenSSL Library\openssl-4.1\bin\openssl.exe"
)
DEFAULT_WIRESHARK_DIR = Path(r"C:\Program Files\Wireshark")
DEFAULT_CIPHER = "TLS_AES_128_GCM_SHA256"
HTTP_REQUEST = (
    b"GET / HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"Connection: close\r\n"
    b"\r\n"
)


class BenchmarkError(RuntimeError):
    """Raised for an expected benchmark/setup failure."""


def print_step(message: str) -> None:
    print(f"\n[+] {message}", flush=True)


def run_checked(command: list[str], *, cwd: Path | None = None,
                timeout: int = 20) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        rendered = subprocess.list2cmdline(command)
        details = (result.stdout or "") + (result.stderr or "")
        raise BenchmarkError(
            f"Command failed (exit {result.returncode}):\n{rendered}\n\n{details[-5000:]}"
        )
    return result


def resolve_executable(explicit: str | None, name: str, candidates: list[Path]) -> str:
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.exists():
            return str(candidate.resolve())
        found = shutil.which(explicit)
        if found:
            return found
        raise BenchmarkError(f"Could not find {name}: {explicit}")

    found = shutil.which(name)
    if found:
        return found
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    raise BenchmarkError(
        f"Could not find {name}. Add it to PATH or pass --{name} \"full\\path\\to\\{name}.exe\"."
    )


def resolve_tools(args: argparse.Namespace) -> dict[str, str]:
    openssl_candidates = [DEFAULT_OPENSSL_WINDOWS]
    wireshark_candidates = [
        DEFAULT_WIRESHARK_DIR / "dumpcap.exe",
        Path(r"C:\Program Files (x86)\Wireshark\dumpcap.exe"),
    ]
    tshark_candidates = [
        DEFAULT_WIRESHARK_DIR / "tshark.exe",
        Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
    ]
    return {
        "openssl": resolve_executable(args.openssl, "openssl", openssl_candidates),
        "dumpcap": resolve_executable(args.dumpcap, "dumpcap", wireshark_candidates),
        "tshark": resolve_executable(args.tshark, "tshark", tshark_candidates),
    }


def detect_loopback_interface(dumpcap: str, requested: str) -> tuple[str, str]:
    listing = run_checked([dumpcap, "-D"], timeout=15)
    lines = listing.stdout.splitlines()

    if requested.lower() != "auto":
        return requested, f"User-selected interface {requested}"

    for line in lines:
        if "loopback" not in line.lower():
            continue
        match = re.match(r"^\s*(\d+)\.\s+(.+)$", line)
        if match:
            return match.group(1), line.strip()

    available = "\n".join(lines) or listing.stderr
    raise BenchmarkError(
        "Could not automatically identify the Npcap Loopback Adapter. "
        "Run 'dumpcap -D' and rerun with --interface <number>.\n\n"
        f"Available interfaces:\n{available}"
    )


def check_environment(tools: dict[str, str], args: argparse.Namespace,
                      interface: str, interface_description: str) -> None:
    print_step("Checking installed tools and project files")
    openssl_version = run_checked([tools["openssl"], "version"], timeout=15).stdout.strip()
    dumpcap_version = run_checked([tools["dumpcap"], "--version"], timeout=15).stdout.strip().splitlines()[0]
    tshark_version = run_checked([tools["tshark"], "--version"], timeout=15).stdout.strip().splitlines()[0]

    groups_result = run_checked(
        [tools["openssl"], "list", "-tls1_3", "-tls-groups"], timeout=20
    )
    groups_text = groups_result.stdout + groups_result.stderr
    if "x25519mlkem768" not in groups_text.lower():
        raise BenchmarkError(
            "This OpenSSL build does not list X25519MLKEM768. "
            "Check the active openssl.exe and its TLS group support."
        )

    cert = PROJECT_ROOT / args.cert
    key = PROJECT_ROOT / args.key
    if not cert.is_file():
        raise BenchmarkError(f"Certificate not found: {cert}\nCreate it before running the benchmark.")
    if not key.is_file():
        raise BenchmarkError(f"Server private key not found: {key}")

    print(f"  OpenSSL : {openssl_version}")
    print(f"  Dumpcap : {dumpcap_version}")
    print(f"  TShark  : {tshark_version}")
    print(f"  Interface: {interface} ({interface_description})")
    print(f"  Certificate: {cert}")
    print(f"  Server key : {key}")
    print("  TLS groups: X25519 and X25519MLKEM768 are available")


def listening_pids(port: int) -> list[int]:
    if os.name != "nt":
        return []
    result = subprocess.run(
        ["netstat", "-ano", "-p", "tcp"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=False,
    )
    pids: set[int] = set()
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP" or parts[3].upper() != "LISTENING":
            continue
        local_endpoint = parts[1]
        if local_endpoint.endswith(f":{port}"):
            try:
                pids.add(int(parts[4]))
            except ValueError:
                pass
    return sorted(pids)


def wait_for_listener(port: int, server: subprocess.Popen[Any], timeout: float,
                      server_log: Path) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if server.poll() is not None:
            tail = server_log.read_text(encoding="utf-8", errors="replace")[-4000:] if server_log.exists() else ""
            raise BenchmarkError(f"OpenSSL server exited before listening.\n{tail}")
        if listening_pids(port):
            return
        time.sleep(0.15)
    tail = server_log.read_text(encoding="utf-8", errors="replace")[-4000:] if server_log.exists() else ""
    raise BenchmarkError(f"Timed out waiting for server on port {port}.\n{tail}")


def start_capture(dumpcap: str, interface: str, pcap_path: Path,
                  log_path: Path) -> subprocess.Popen[Any]:
    pcap_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = open(log_path, "w", encoding="utf-8", errors="replace")
    command = [dumpcap, "-i", interface, "-w", str(pcap_path), "-q"]
    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    try:
        process = subprocess.Popen(
            command,
            cwd=str(PROJECT_ROOT),
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            creationflags=creationflags,
            start_new_session=(os.name != "nt"),
        )
    except Exception:
        log_handle.close()
        raise
    # Keep the handle alive for the duration of the capture process.
    process._benchmark_log_handle = log_handle  # type: ignore[attr-defined]
    time.sleep(0.8)
    if process.poll() is not None:
        log_handle.close()
        details = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        raise BenchmarkError(f"Dumpcap failed to start.\n{details}")
    return process


def stop_capture(process: subprocess.Popen[Any]) -> None:
    if process.poll() is None:
        try:
            if os.name == "nt":
                process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                process.send_signal(signal.SIGINT)
            process.wait(timeout=12)
        except Exception:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    log_handle = getattr(process, "_benchmark_log_handle", None)
    if log_handle:
        log_handle.close()


def start_server(openssl: str, scenario: str, group: str, count: int,
                 args: argparse.Namespace, server_log: Path) -> subprocess.Popen[Any]:
    total_connections = count + args.warmup
    command = [
        openssl, "s_server",
        "-accept", f"{args.host}:{args.port}",
        "-4",
        "-cert", str((PROJECT_ROOT / args.cert).resolve()),
        "-key", str((PROJECT_ROOT / args.key).resolve()),
        "-tls1_3",
        "-groups", group,
        "-ciphersuites", args.cipher,
        "-naccept", str(total_connections),
        "-www",
        "-brief",
    ]
    server_log.parent.mkdir(parents=True, exist_ok=True)
    log_handle = open(server_log, "w", encoding="utf-8", errors="replace")
    try:
        process = subprocess.Popen(
            command,
            cwd=str(PROJECT_ROOT),
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0),
            start_new_session=(os.name != "nt"),
        )
    except Exception:
        log_handle.close()
        raise
    process._benchmark_log_handle = log_handle  # type: ignore[attr-defined]
    wait_for_listener(args.port, process, args.startup_timeout, server_log)
    print(f"  Server listening at {args.host}:{args.port} ({scenario}, {group})")
    return process


def stop_process(process: subprocess.Popen[Any] | None) -> None:
    if process is None or process.poll() is not None:
        if process is not None:
            handle = getattr(process, "_benchmark_log_handle", None)
            if handle and not handle.closed:
                handle.close()
        return
    try:
        if os.name == "nt":
            process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            process.send_signal(signal.SIGTERM)
        process.wait(timeout=5)
    except Exception:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    handle = getattr(process, "_benchmark_log_handle", None)
    if handle and not handle.closed:
        handle.close()


def run_client(openssl: str, group: str, keylog: Path,
               args: argparse.Namespace, trial_number: int) -> str:
    command = [
        openssl, "s_client",
        "-connect", f"{args.host}:{args.port}",
        "-servername", "localhost",
        "-tls1_3",
        "-groups", group,
        "-ciphersuites", args.cipher,
        "-CAfile", str((PROJECT_ROOT / args.cert).resolve()),
        "-verify", "1",
        "-verify_return_error",
        "-verify_hostname", "localhost",
        "-keylogfile", str(keylog.resolve()),
        "-brief",
        "-no-interactive",
        "-no_ign_eof",
    ]
    try:
        result = subprocess.run(
            command,
            cwd=str(PROJECT_ROOT),
            input=HTTP_REQUEST,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=args.client_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BenchmarkError(f"Client trial {trial_number} timed out after {args.client_timeout}s.") from exc

    output = result.stdout.decode("utf-8", errors="replace") if isinstance(result.stdout, bytes) else str(result.stdout)
    if result.returncode != 0 or "CONNECTION ESTABLISHED" not in output:
        raise BenchmarkError(
            f"Client trial {trial_number} did not complete successfully (exit {result.returncode}).\n"
            f"Client output:\n{output[-3000:]}"
        )
    if "Verification: OK" not in output:
        # OpenSSL output formats can differ; an error string is a reliable failure indicator.
        if re.search(r"verify error|verification error|certificate verify failed", output, re.IGNORECASE):
            raise BenchmarkError(f"Certificate verification failed in trial {trial_number}.\n{output[-3000:]}")
    return output


def capture_scenario(scenario: str, group: str, tools: dict[str, str],
                     interface: str, args: argparse.Namespace) -> tuple[Path, Path, Path]:
    capture_dir = PROJECT_ROOT / "captures" / scenario
    logs_dir = PROJECT_ROOT / "logs" / scenario
    capture_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    label = "classical-x25519" if scenario == "classical" else "hybrid-x25519mlkem768"
    pcap_path = capture_dir / f"{label}-{args.count}-trials.pcapng"
    keylog_path = capture_dir / f"{scenario}.keys"
    server_log = logs_dir / "server.log"
    dumpcap_log = logs_dir / "dumpcap.log"

    for file_path in (pcap_path, keylog_path):
        if file_path.exists():
            file_path.unlink()

    existing = listening_pids(args.port)
    if existing:
        raise BenchmarkError(
            f"Port {args.port} is already listening (PID(s): {existing}). "
            "Stop the old server with Ctrl+C before starting the benchmark."
        )

    print_step(f"Starting {scenario.upper()} scenario ({args.count} measured + {args.warmup} warm-up trials)")
    server: subprocess.Popen[Any] | None = None
    capture: subprocess.Popen[Any] | None = None
    try:
        server = start_server(tools["openssl"], scenario, group,
                              args.count, args, server_log)
        capture = start_capture(tools["dumpcap"], interface, pcap_path, dumpcap_log)
        print(f"  Capture file: {pcap_path.relative_to(PROJECT_ROOT)}")
        print("  Capture filter: none (all loopback packets are recorded)")
        print("  Running fresh TLS client processes:")

        total = args.count + args.warmup
        for index in range(1, total + 1):
            run_client(tools["openssl"], group, keylog_path, args, index)
            kind = "warm-up" if index <= args.warmup else "measured"
            if index <= args.warmup or index == total or index % max(1, args.progress_every) == 0:
                print(f"    {index:>3}/{total} complete ({kind})", flush=True)
            if args.pause > 0 and index < total:
                time.sleep(args.pause)

        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            raise BenchmarkError(
                "OpenSSL server did not exit after the configured number of accepted connections. "
                "Check server.log and client logs."
            )
        if server.returncode not in (0, None):
            tail = server_log.read_text(encoding="utf-8", errors="replace")[-3000:]
            raise BenchmarkError(f"OpenSSL server exited with code {server.returncode}.\n{tail}")

    finally:
        if capture is not None:
            stop_capture(capture)
        if server is not None:
            stop_process(server)

    if not pcap_path.is_file() or pcap_path.stat().st_size < 100:
        raise BenchmarkError(f"Capture file is missing or unexpectedly small: {pcap_path}")
    if not keylog_path.is_file() or keylog_path.stat().st_size == 0:
        raise BenchmarkError(f"Key log file was not created or is empty: {keylog_path}")

    return pcap_path, keylog_path, server_log


def extract_handshake_events(tshark: str, pcap: Path, keylog: Path,
                             port: int) -> list[dict[str, str]]:
    display_filter = (
        f"tcp.port == {port} && "
        "(tls.handshake.type == 1 || tls.handshake.type == 2 || tls.handshake.type == 20)"
    )
    command = [
        tshark,
        "-2",
        "-r", str(pcap),
        "-o", f"tls.keylog_file:{keylog.resolve()}",
        "-Y", display_filter,
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=/t",
        "-E", "quote=d",
        # A single captured TCP frame can contain multiple TLS handshake
        # messages (for example, a coalesced server flight). Export every
        # occurrence of tls.handshake.type rather than only the first one.
        "-E", "occurrence=a",
        "-e", "tcp.stream",
        "-e", "frame.time_epoch",
        "-e", "tls.handshake.type",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
    ]
    result = run_checked(command, cwd=PROJECT_ROOT, timeout=120)
    reader = csv.DictReader(result.stdout.splitlines(), delimiter="\t")
    required = {"tcp.stream", "frame.time_epoch", "tls.handshake.type", "tcp.srcport", "tcp.dstport"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        raise BenchmarkError(f"Unexpected TShark fields output. Headers: {reader.fieldnames}")
    expanded: list[dict[str, str]] = []
    for row in reader:
        # With occurrence=a, TShark may return multiple handshake types in
        # one field, separated by commas. The other selected fields describe
        # the containing frame and are shared by those handshake messages.
        raw_types = row.get("tls.handshake.type", "")
        handshake_types = [item.strip() for item in raw_types.split(",") if item.strip()]
        for handshake_type in handshake_types:
            expanded_row = dict(row)
            expanded_row["tls.handshake.type"] = handshake_type
            expanded.append(expanded_row)
    return expanded


def build_trial_rows(events: list[dict[str, str]], port: int,
                     group: str, warmup: int) -> tuple[list[dict[str, Any]], list[str]]:
    streams: dict[str, dict[str, float]] = defaultdict(dict)
    for event in events:
        try:
            stream = event["tcp.stream"].strip()
            timestamp = float(event["frame.time_epoch"].strip())
            handshake_type = event["tls.handshake.type"].strip()
            src = int(event["tcp.srcport"].strip())
            dst = int(event["tcp.dstport"].strip())
        except (KeyError, ValueError, TypeError):
            continue
        if not stream:
            continue

        key: str | None = None
        if handshake_type == "1" and dst == port:
            key = "client_hello"
        elif handshake_type == "2" and src == port:
            key = "server_hello"
        elif handshake_type == "20" and src == port:
            key = "server_finished"
        elif handshake_type == "20" and dst == port:
            key = "client_finished"

        if key:
            previous = streams[stream].get(key)
            streams[stream][key] = timestamp if previous is None else min(previous, timestamp)

    ordered = sorted(
        ((stream, values) for stream, values in streams.items() if "client_hello" in values),
        key=lambda item: item[1]["client_hello"],
    )

    rows: list[dict[str, Any]] = []
    missing: list[str] = []
    for position, (stream, values) in enumerate(ordered, start=1):
        is_warmup = position <= warmup
        needed = ("client_hello", "server_hello", "server_finished", "client_finished")
        absent = [name for name in needed if name not in values]
        row: dict[str, Any] = {
            "capture_order": position,
            "trial": (position - warmup) if not is_warmup else "",
            "tcp_stream": stream,
            "scenario_group": group,
            "warmup": is_warmup,
            "status": "incomplete" if absent else "complete",
            "missing_messages": ";".join(absent),
        }
        for name in needed:
            row[f"{name}_epoch"] = values.get(name, "")

        if not absent:
            ch = values["client_hello"]
            sh = values["server_hello"]
            sf = values["server_finished"]
            cf = values["client_finished"]
            row["clienthello_to_serverhello_ms"] = (sh - ch) * 1000
            row["clienthello_to_server_finished_ms"] = (sf - ch) * 1000
            row["clienthello_to_client_finished_ms"] = (cf - ch) * 1000
        else:
            row["clienthello_to_serverhello_ms"] = ""
            row["clienthello_to_server_finished_ms"] = ""
            row["clienthello_to_client_finished_ms"] = ""
            missing.append(f"TCP stream {stream}: missing {', '.join(absent)}")
        rows.append(row)

    return rows, missing


def write_trial_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "capture_order", "trial", "tcp_stream", "scenario_group", "warmup", "status", "missing_messages",
        "client_hello_epoch", "server_hello_epoch", "server_finished_epoch", "client_finished_epoch",
        "clienthello_to_serverhello_ms", "clienthello_to_server_finished_ms",
        "clienthello_to_client_finished_ms",
    ]
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def make_summary(scenario: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    measured = [row for row in rows if not row["warmup"] and row["status"] == "complete"]
    metrics = [
        ("ClientHello_to_ServerHello_ms", "clienthello_to_serverhello_ms"),
        ("ClientHello_to_ServerFinished_ms", "clienthello_to_server_finished_ms"),
        ("ClientHello_to_ClientFinished_ms", "clienthello_to_client_finished_ms"),
    ]
    summary: list[dict[str, Any]] = []
    for label, key in metrics:
        values = [float(row[key]) for row in measured]
        if not values:
            summary.append({
                "scenario": scenario, "metric": label, "valid_trials": 0,
                "mean_ms": "", "median_ms": "", "stdev_ms": "", "min_ms": "", "max_ms": "",
            })
            continue
        summary.append({
            "scenario": scenario,
            "metric": label,
            "valid_trials": len(values),
            "mean_ms": statistics.mean(values),
            "median_ms": statistics.median(values),
            "stdev_ms": statistics.stdev(values) if len(values) > 1 else 0.0,
            "min_ms": min(values),
            "max_ms": max(values),
        })
    return summary


def write_summary_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = ["scenario", "metric", "valid_trials", "mean_ms", "median_ms", "stdev_ms", "min_ms", "max_ms"]
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def print_summary(all_summary: list[dict[str, Any]]) -> None:
    print_step("Summary (milliseconds)")
    print(f"{'Scenario':<12} {'Metric':<38} {'N':>4} {'Mean':>11} {'Median':>11} {'StdDev':>11}")
    print("-" * 92)
    for row in all_summary:
        def fmt(value: Any) -> str:
            return "-" if value == "" else f"{float(value):.3f}"
        print(
            f"{row['scenario']:<12} {row['metric']:<38} {row['valid_trials']:>4} "
            f"{fmt(row['mean_ms']):>11} {fmt(row['median_ms']):>11} {fmt(row['stdev_ms']):>11}"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Capture and compare 50 (or more) TLS 1.3 X25519 and X25519MLKEM768 handshakes."
    )
    parser.add_argument("--count", type=int, default=50, help="Number of measured connections per scenario (default: 50).")
    parser.add_argument("--warmup", type=int, default=2, help="Warm-up connections excluded from statistics (default: 2).")
    parser.add_argument("--host", default="127.0.0.1", help="IPv4 loopback address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=4433, help="TLS server port (default: 4433).")
    parser.add_argument("--cipher", default=DEFAULT_CIPHER, help=f"TLS 1.3 cipher suite (default: {DEFAULT_CIPHER}).")
    parser.add_argument("--interface", default="auto", help="Dumpcap interface number/name, or 'auto' for Loopback Adapter.")
    parser.add_argument("--openssl", help="Full path to openssl.exe (optional if it is on PATH).")
    parser.add_argument("--dumpcap", help="Full path to dumpcap.exe (optional if it is on PATH).")
    parser.add_argument("--tshark", help="Full path to tshark.exe (optional if it is on PATH).")
    parser.add_argument("--cert", default="server.crt", help="Server certificate path relative to project root.")
    parser.add_argument("--key", default="server.key", help="Server private-key path relative to project root.")
    parser.add_argument("--client-timeout", type=int, default=20, help="Timeout per client connection in seconds.")
    parser.add_argument("--startup-timeout", type=float, default=12.0, help="Server startup timeout in seconds.")
    parser.add_argument("--pause", type=float, default=0.15, help="Pause between client trials in seconds.")
    parser.add_argument("--progress-every", type=int, default=10, help="Print progress every N connections.")
    parser.add_argument("--check-only", action="store_true", help="Check tools, TLS groups, certificate and Loopback interface; do not run trials.")
    args = parser.parse_args()
    if args.count < 1 or args.warmup < 0:
        parser.error("--count must be at least 1 and --warmup cannot be negative.")
    if not (1 <= args.port <= 65535):
        parser.error("--port must be between 1 and 65535.")
    if args.progress_every < 1:
        parser.error("--progress-every must be at least 1.")
    return args


def main() -> int:
    args = parse_args()
    try:
        tools = resolve_tools(args)
        interface, description = detect_loopback_interface(tools["dumpcap"], args.interface)
        check_environment(tools, args, interface, description)
        if args.check_only:
            print("\nEnvironment check completed. No connections were started.")
            return 0

        if os.name != "nt":
            print("Warning: this script is primarily designed for Windows/Npcap. Review process-stop behavior on other OSes.")

        all_summaries: list[dict[str, Any]] = []
        scenarios = [
            ("classical", "X25519"),
            ("hybrid", "X25519MLKEM768"),
        ]

        for scenario, group in scenarios:
            pcap, keylog, server_log = capture_scenario(scenario, group, tools, interface, args)
            print_step(f"Analyzing {scenario} capture with TShark")
            events = extract_handshake_events(tools["tshark"], pcap, keylog, args.port)
            rows, missing = build_trial_rows(events, args.port, group, args.warmup)
            trial_csv = PROJECT_ROOT / "results" / "benchmark" / scenario / "trials.csv"
            write_trial_csv(trial_csv, rows)
            summary = make_summary(scenario, rows)
            all_summaries.extend(summary)

            measured_valid = sum(1 for row in rows if not row["warmup"] and row["status"] == "complete")
            print(f"  Captured TCP/TLS streams: {len(rows)}")
            print(f"  Complete measured handshakes: {measured_valid}/{args.count}")
            print(f"  Trial data: {trial_csv.relative_to(PROJECT_ROOT)}")
            if missing:
                print("  WARNING: Some streams could not be fully decoded:")
                for item in missing[:10]:
                    print(f"    - {item}")
                if len(missing) > 10:
                    print(f"    ... and {len(missing) - 10} more")
            if measured_valid < args.count:
                print("  WARNING: Summary statistics use only complete measured handshakes.")

        summary_path = PROJECT_ROOT / "results" / "benchmark" / "summary.csv"
        write_summary_csv(summary_path, all_summaries)
        print_summary(all_summaries)
        print(f"\nSummary CSV: {summary_path}")
        print("\nIMPORTANT: Keep captures/*/*.keys and server.key private. Do not commit them to a public repository.")
        return 0

    except (BenchmarkError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        print("\nNo result should be treated as complete unless the script reports 50/50 complete measured handshakes for both scenarios.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())