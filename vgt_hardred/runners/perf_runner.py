"""System overhead, HTTP latency (p50/p95/p99), deterministic CPU & fsync I/O runner.

AP5 reproducibility: the HTTP benchmark is executed as
`warm-up runs (discarded) + N measured sub-runs`, and RPS/p50/p95/p99 are the
median of the measured sub-runs. Host CPU/memory load, VM load/memory, CPU count
and CPU governor are collected as bounded, failure-tolerant metadata and stored
in PerfMetrics (and therefore in the report scorecard/meta artifacts). When a
source is unavailable the corresponding field is "NOT_TESTED" (text) or None
(numeric); no value is invented.
"""

from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vgt_hardred.adapters.base import ContenderAdapter
from vgt_hardred.models import PerfMetrics
from vgt_hardred.vm_control import VMController

_HTTP_WARMUP_DEFAULT = 1
_HTTP_RUNS_DEFAULT = 3
_HTTP_RUNS_MIN = 1
_HTTP_RUNS_MAX = 9
_HTTP_WARMUP_MAX = 3
_NETBENCH_REQUESTS = 36
_NETBENCH_CONCURRENCY = 8
_NETBENCH_TIMEOUT_MS = 5000
_NETBENCH_PROCESS_TIMEOUT_SEC = 90
_VM_ENV_TIMEOUT_SEC = 12
_HOST_ENV_SAMPLE_SEC = 0.2
_NOT_TESTED = "NOT_TESTED"

# Bounded, read-only Linux environment sample. Never writes to the VM.
_VM_ENV_PY = r'''
import glob, json, os

out = {"status": "OK", "error": ""}
try:
    with open("/proc/loadavg", "r", encoding="utf-8") as stream:
        parts = stream.read().split()
    out["load_1m"] = float(parts[0])
    out["load_5m"] = float(parts[1])
    out["load_15m"] = float(parts[2])
except Exception as exc:
    out["status"] = "PARTIAL"
    out["error"] = ("loadavg: %s" % str(exc))[:120]
try:
    memory = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as stream:
        for line in stream:
            if line.startswith("MemTotal:"):
                memory["total_kib"] = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                memory["available_kib"] = int(line.split()[1])
    if "total_kib" in memory:
        out["mem_total_mib"] = round(memory["total_kib"] / 1024.0, 1)
    if "total_kib" in memory and "available_kib" in memory:
        out["mem_used_mib"] = round((memory["total_kib"] - memory["available_kib"]) / 1024.0, 1)
except Exception as exc:
    out["status"] = "PARTIAL"
    out["error"] = (out.get("error", "") + " meminfo: %s" % str(exc))[:160]
try:
    out["cpu_count"] = int(os.cpu_count() or 0)
except Exception:
    out["cpu_count"] = 0
try:
    governors = set()
    for path in glob.glob("/sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor"):
        try:
            with open(path, "r", encoding="utf-8") as stream:
                value = stream.read().strip()
            if value:
                governors.add(value)
        except OSError:
            pass
    out["cpu_governors"] = sorted(governors)
    out["cpu_governor"] = "|".join(out["cpu_governors"]) if out["cpu_governors"] else "unavailable"
except Exception:
    out["cpu_governors"] = []
    out["cpu_governor"] = "unavailable"
print(json.dumps(out))
'''


def _bounded_int(value: int | None, default: int, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(minimum, min(maximum, value))


def _env_bounded_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return _bounded_int(int(raw.strip()), default, minimum=minimum, maximum=maximum)
    except ValueError:
        return default


def _parse_netbench(stdout: str) -> dict[str, float] | None:
    """Parse one hardred-netbench http-bench JSON document (None when unparseable)."""
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        document = json.loads(text)
    except ValueError:
        return None
    if not isinstance(document, dict):
        return None
    sample: dict[str, float] = {}
    for key in ("rps", "p50_ms", "p95_ms", "p99_ms", "ok_2xx", "transport_errors", "server_5xx"):
        value = document.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            value = 0
        try:
            sample[key] = float(value)
        except (TypeError, ValueError):
            sample[key] = 0.0
    return sample


def _run_http_bench(
    netbench_bin: Path,
    base_url: str,
    *,
    requests: int,
    concurrency: int,
    process_timeout_sec: int,
) -> tuple[dict[str, float] | None, str]:
    """Run one bounded hardred-netbench http-bench sub-run."""
    try:
        proc = subprocess.run(
            [
                str(netbench_bin),
                "http-bench",
                "-url",
                f"{base_url}/index.php",
                "-requests",
                str(requests),
                "-concurrency",
                str(concurrency),
                "-timeout-ms",
                str(_NETBENCH_TIMEOUT_MS),
            ],
            capture_output=True,
            text=True,
            timeout=process_timeout_sec,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)[:160]
    sample = _parse_netbench(proc.stdout or "")
    if sample is None:
        detail = (proc.stderr or "").strip()[:160] or f"rc={proc.returncode}"
        return None, detail
    return sample, ""


def _median_float(runs: list[dict[str, float]], key: str, digits: int = 4) -> float:
    values = [float(run[key]) for run in runs if isinstance(run.get(key), (int, float))]
    if not values:
        return 0.0
    return round(float(statistics.median(values)), digits)


def _median_int(runs: list[dict[str, float]], *keys: str) -> int:
    values: list[float] = []
    for run in runs:
        total = 0.0
        for key in keys:
            value = run.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                total += float(value)
        values.append(total)
    if not values:
        return 0
    return int(round(float(statistics.median(values))))


def _windows_host_utilization(sample_sec: float = _HOST_ENV_SAMPLE_SEC) -> tuple[float | None, float | None]:
    """Sample Windows host CPU utilisation and memory load with kernel32 (no dependencies)."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

    class FileTime(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class MemoryStatusEx(ctypes.Structure):
        _fields_ = [
            ("dwLength", wintypes.DWORD),
            ("dwMemoryLoad", wintypes.DWORD),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    def _ticks() -> tuple[int, int, int]:
        idle, kernel, user = FileTime(), FileTime(), FileTime()
        if not kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            raise OSError("GetSystemTimes failed")
        widen = lambda value: (int(value.dwHighDateTime) << 32) | int(value.dwLowDateTime)  # noqa: E731
        return widen(idle), widen(kernel), widen(user)

    idle_a, kernel_a, user_a = _ticks()
    time.sleep(max(0.0, float(sample_sec)))
    idle_b, kernel_b, user_b = _ticks()
    total = (kernel_b - kernel_a) + (user_b - user_a)
    idle = idle_b - idle_a
    cpu_util = None
    if total > 0:
        cpu_util = round(100.0 * max(0.0, total - idle) / total, 2)

    memory = MemoryStatusEx()
    memory.dwLength = ctypes.sizeof(MemoryStatusEx)
    mem_used_pct = None
    if kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
        mem_used_pct = round(float(memory.dwMemoryLoad), 2)
    return cpu_util, mem_used_pct


def collect_host_environment() -> dict[str, Any]:
    """Bounded best-effort host load metadata (never raises; missing values stay None/NOT_TESTED)."""
    info: dict[str, Any] = {
        "status": _NOT_TESTED,
        "platform": sys.platform,
        "cpu_count": None,
        "cpu_util_pct": None,
        "mem_used_pct": None,
        "load_1m": None,
        "error": "",
        "sampled_utc": datetime.now(timezone.utc).isoformat(),
    }
    try:
        cpu_count = os.cpu_count()
        info["cpu_count"] = int(cpu_count) if cpu_count else None
        if sys.platform == "win32":
            cpu_util, mem_used_pct = _windows_host_utilization()
            info["cpu_util_pct"] = cpu_util
            info["mem_used_pct"] = mem_used_pct
            info["status"] = "OK" if cpu_util is not None or mem_used_pct is not None else "PARTIAL"
        else:
            try:
                load_1m, load_5m, load_15m = os.getloadavg()
                info["load_1m"] = round(float(load_1m), 3)
                info["load_5m"] = round(float(load_5m), 3)
                info["load_15m"] = round(float(load_15m), 3)
            except OSError:
                pass
            try:
                with open("/proc/meminfo", "r", encoding="utf-8") as stream:
                    memory = {}
                    for line in stream:
                        if line.startswith("MemTotal:"):
                            memory["total"] = int(line.split()[1])
                        elif line.startswith("MemAvailable:"):
                            memory["available"] = int(line.split()[1])
                if memory.get("total"):
                    info["mem_used_pct"] = round(
                        100.0 * max(0.0, memory["total"] - memory.get("available", memory["total"])) / memory["total"],
                        2,
                    )
            except OSError:
                pass
            info["status"] = "OK" if info["load_1m"] is not None or info["mem_used_pct"] is not None else "PARTIAL"
    except Exception as exc:  # metadata must never abort the benchmark
        info["status"] = _NOT_TESTED
        info["error"] = str(exc)[:200]
    return info


def collect_vm_environment(vm: VMController) -> dict[str, Any]:
    """Bounded best-effort VM load/memory/CPU-governor metadata (failure tolerated)."""
    info: dict[str, Any] = {
        "status": _NOT_TESTED,
        "error": "",
        "load_1m": None,
        "load_5m": None,
        "load_15m": None,
        "cpu_count": None,
        "mem_total_mib": None,
        "mem_used_mib": None,
        "cpu_governor": _NOT_TESTED,
        "cpu_governors": [],
        "sampled_utc": datetime.now(timezone.utc).isoformat(),
    }
    try:
        rc, out, err = vm.ssh("python3 -", timeout_sec=_VM_ENV_TIMEOUT_SEC, stdin_text=_VM_ENV_PY)
    except Exception as exc:
        info["error"] = f"VM environment sample failed: {str(exc)[:160]}"
        return info
    if rc != 0 or not (out or "").strip():
        info["error"] = (err or "").strip()[:160] or f"VM environment sample failed (rc={rc})"
        return info
    lines = [line for line in (out or "").splitlines() if line.strip()]
    try:
        document = json.loads(lines[-1])
    except ValueError:
        info["error"] = "VM environment sample was not valid JSON"
        return info
    if not isinstance(document, dict):
        info["error"] = "VM environment sample was not a JSON object"
        return info
    for key in ("load_1m", "load_5m", "load_15m", "cpu_count", "mem_total_mib", "mem_used_mib"):
        value = document.get(key)
        info[key] = value if isinstance(value, (int, float)) and not isinstance(value, bool) else None
    governors = document.get("cpu_governors")
    info["cpu_governors"] = [str(item) for item in governors] if isinstance(governors, list) else []
    governor = document.get("cpu_governor")
    if isinstance(governor, str) and governor.strip() and governor.strip() != "unavailable":
        info["cpu_governor"] = governor.strip()
    info["status"] = str(document.get("status") or "OK")
    info["error"] = str(document.get("error") or "")[:200]
    return info


def run_perf_domain(
    vm: VMController,
    adapter: ContenderAdapter,
    netbench_bin: Path,
    hardening_index: int,
    lsm_active: list[str],
    *,
    warmup_runs: int | None = None,
    measurement_runs: int | None = None,
    netbench_requests: int = _NETBENCH_REQUESTS,
    netbench_concurrency: int = _NETBENCH_CONCURRENCY,
    process_timeout_sec: int = _NETBENCH_PROCESS_TIMEOUT_SEC,
) -> PerfMetrics:
    """Measure perf with warm-up, N measured sub-runs (median) and environment metadata."""
    metrics = PerfMetrics(lynis_hardening_index=hardening_index, lsm_active=lsm_active)
    warmups = (
        _env_bounded_int("VGT_HARDRED_PERF_WARMUP", _HTTP_WARMUP_DEFAULT, minimum=0, maximum=_HTTP_WARMUP_MAX)
        if warmup_runs is None
        else _bounded_int(warmup_runs, _HTTP_WARMUP_DEFAULT, minimum=0, maximum=_HTTP_WARMUP_MAX)
    )
    runs = (
        _env_bounded_int("VGT_HARDRED_PERF_RUNS", _HTTP_RUNS_DEFAULT, minimum=_HTTP_RUNS_MIN, maximum=_HTTP_RUNS_MAX)
        if measurement_runs is None
        else _bounded_int(measurement_runs, _HTTP_RUNS_DEFAULT, minimum=_HTTP_RUNS_MIN, maximum=_HTTP_RUNS_MAX)
    )
    metrics.http_warmup_runs = warmups
    metrics.http_runs = runs

    host_info = collect_host_environment()
    vm_info = collect_vm_environment(vm)
    metrics.host_environment_status = host_info.get("status", _NOT_TESTED)
    metrics.host_cpu_util_pct = host_info.get("cpu_util_pct")
    metrics.host_mem_used_pct = host_info.get("mem_used_pct")
    metrics.host_cpu_count = host_info.get("cpu_count")
    metrics.vm_environment_status = vm_info.get("status", _NOT_TESTED)
    metrics.vm_load_1m = vm_info.get("load_1m")
    metrics.vm_load_5m = vm_info.get("load_5m")
    metrics.vm_load_15m = vm_info.get("load_15m")
    metrics.vm_cpu_count = vm_info.get("cpu_count")
    metrics.vm_mem_total_mib = vm_info.get("mem_total_mib")
    metrics.cpu_governor = str(vm_info.get("cpu_governor") or _NOT_TESTED)
    if metrics.vm_environment_status == _NOT_TESTED:
        metrics.cpu_governor = _NOT_TESTED

    # 1. HTTP throughput & tail latency from host -> eth1 (:80/index.php)
    warmup_errors: list[str] = []
    run_errors: list[str] = []
    measured: list[dict[str, float]] = []
    if netbench_bin.is_file():
        for _ in range(warmups):
            sample, error = _run_http_bench(
                netbench_bin,
                vm.cfg.http_base_url,
                requests=netbench_requests,
                concurrency=netbench_concurrency,
                process_timeout_sec=process_timeout_sec,
            )
            if sample is None:
                warmup_errors.append(error)
        for _ in range(runs):
            sample, error = _run_http_bench(
                netbench_bin,
                vm.cfg.http_base_url,
                requests=netbench_requests,
                concurrency=netbench_concurrency,
                process_timeout_sec=process_timeout_sec,
            )
            if sample is None:
                run_errors.append(error)
            else:
                measured.append(sample)
        if measured:
            metrics.http_rps = _median_float(measured, "rps")
            metrics.http_p50_ms = _median_float(measured, "p50_ms")
            metrics.http_p95_ms = _median_float(measured, "p95_ms")
            metrics.http_p99_ms = _median_float(measured, "p99_ms")
            metrics.http_ok = _median_int(measured, "ok_2xx")
            metrics.http_errors = _median_int(measured, "transport_errors", "server_5xx")
            metrics.http_bench_status = "OK" if len(measured) == runs else "PARTIAL"
        else:
            metrics.http_bench_status = _NOT_TESTED
        metrics.http_runs_detail = [
            {key: round(float(run.get(key, 0.0)), 4) for key in ("rps", "p50_ms", "p95_ms", "p99_ms", "ok_2xx")}
            for run in measured
        ]
    else:
        metrics.http_bench_status = _NOT_TESTED
    metrics.perf_environment = {
        "schema": "vgt-hardred/perf-environment/v1",
        "collected_utc": datetime.now(timezone.utc).isoformat(),
        "host": host_info,
        "vm": vm_info,
        "cpu_governor": metrics.cpu_governor,
        "http_bench": {
            "status": metrics.http_bench_status,
            "aggregation": "median",
            "warmup_runs_requested": warmups,
            "warmup_runs_completed": max(0, warmups - len(warmup_errors)),
            "measurement_runs_requested": runs,
            "measurement_runs_used": len(measured),
            "requests_per_run": int(netbench_requests),
            "concurrency": int(netbench_concurrency),
            "warmup_errors": warmup_errors[:3],
            "run_errors": run_errors[:3],
        },
    }

    # 2. Sample security processes RSS/CPU
    rss, cpu, used_mib = vm.read_process_stats(adapter.service_names())
    metrics.security_rss_mib = rss
    metrics.security_cpu_pct = cpu
    metrics.system_mem_used_mib = used_mib

    # 3. Uniform deterministic CPU + 4KB fsync random-write microbench across all 4 SUTs
    io_py = r'''
import json, os, time

t0 = time.perf_counter()
cnt = 0
for n in range(2, 24000):
    ok = True
    for d in range(2, int(n**0.5) + 1):
        if n % d == 0:
            ok = False
            break
    if ok:
        cnt += 1
dt_cpu = max(0.001, time.perf_counter() - t0)
eps = round(cnt / dt_cpu, 2)

fio_dir = "/tmp/hardred-sandbox/fio"
os.makedirs(fio_dir, exist_ok=True)
p = os.path.join(fio_dir, "bench.bin")
lat = []
block = b"VGT" * 1365 + b"X"
fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
t_all = time.perf_counter()
for i in range(400):
    t1 = time.perf_counter()
    os.lseek(fd, (i * 4096) % (1024 * 1024), os.SEEK_SET)
    os.write(fd, block)
    os.fsync(fd)
    lat.append((time.perf_counter() - t1) * 1000.0)
dt_all = max(0.001, time.perf_counter() - t_all)
os.close(fd)
lat.sort()

print(json.dumps({
    "sysbench_eps": eps,
    "fio_iops": round(400.0 / dt_all, 2),
    "fio_p99_ms": round(lat[int(0.99 * len(lat)) - 1], 3),
}))
'''
    rc, out, _ = vm.ssh("python3 -", timeout_sec=60, stdin_text=io_py)
    if rc == 0 and out.strip():
        try:
            d = json.loads(out.strip().splitlines()[-1])
            metrics.sysbench_events_per_sec = float(d.get("sysbench_eps", 0.0))
            metrics.fio_randwrite_iops = float(d.get("fio_iops", 0.0))
            metrics.fio_randwrite_lat_p99_ms = float(d.get("fio_p99_ms", 0.0))
        except Exception:
            pass

    return metrics
