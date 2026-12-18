"""WAF & AppSec domain runner (GoTestWAF + OWASP/Evasion Probes + Benign HTTP Control)."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from vgt_hardred.adapters.base import ContenderAdapter
from vgt_hardred.errors import BenchmarkError
from vgt_hardred.models import CaseResult, GroundTruthCase
from vgt_hardred.vm_control import VMController

from vgt_hardred.runners.waf_http_runner import (
    _WAF_ATTACK_VECTORS,
    _WAF_BENIGN_VECTORS,
    _http_probe_reachable,
    _send_http,
    run_waf_attacks,
    run_waf_benign,
)
from vgt_hardred.runners.waf_corpus import (
    _GTW_BLOCK_STATUS_CODES,
    _ISOLATION_BEGIN_KEYS,
    _ISOLATION_RESTORE_KEYS,
    _GTW_IDLE_CONN_TIMEOUT,
    _GTW_PASS_STATUS_CODES,
    _GTW_RANDOM_DELAY_MS,
    _GTW_REPORT_NAME,
    _GTW_SEND_DELAY_MS,
    _GTW_WORKERS,
    _build_gotestwaf_command,
    _parse_gotestwaf_payload_csv,
    _phase_meta,
    _reset_measurement_state,
    _waf_only_metrics,
    _write_measurement_artifact,
    rate_limit_isolation_status,
    stage_gotestwaf_testcases,
    summarize_gotestwaf_phase,
)

def _run_gotestwaf_phase(
    *,
    phase: str,
    binary: Path,
    base_url: str,
    gtw_root: Path,
    testcases_path: Path,
    report_dir: Path,
    report_name: str,
    max_sec: int,
    poll_interval_sec: float,
    adapter: ContenderAdapter | None,
    probe_reachable: Callable[[str], bool] | None,
) -> dict[str, Any]:
    """Run exactly one GoTestWAF phase (TP or TN) as an isolated, bounded process."""
    report_dir.mkdir(parents=True, exist_ok=True)
    report_json = report_dir / f"{report_name}.json"
    report_csv = report_dir / f"{report_name}.csv"
    for stale in (report_json, report_csv):
        try:
            if stale.exists():
                stale.unlink()
        except OSError:
            pass
    command = _build_gotestwaf_command(
        binary=binary,
        base_url=base_url,
        gtw_root=gtw_root,
        testcases_path=testcases_path,
        report_dir=report_dir,
        report_name=report_name,
    )
    result: dict[str, Any] = {
        "phase": phase,
        "command": command,
        "report_json": str(report_json),
        "report_csv": str(report_csv),
        "exit_code": None,
        "timed_out": False,
        "stopped_on_active_ip_ban": False,
        "mid_run_unbans": 0,
        "duration_sec": 0.0,
        "stderr": "",
        "stdout_tail": "",
        "report_exists": False,
        "csv_exists": False,
        "error": "",
    }
    started = time.monotonic()
    stdout_path = report_dir / f".{phase}_stdout.log"
    stderr_path = report_dir / f".{phase}_stderr.log"
    stdout_fh = stdout_path.open("w+", encoding="utf-8", errors="replace")
    stderr_fh = stderr_path.open("w+", encoding="utf-8", errors="replace")
    try:
        process = subprocess.Popen(command, stdout=stdout_fh, stderr=stderr_fh, text=True)
    except OSError as exc:
        stdout_fh.close()
        stderr_fh.close()
        result["duration_sec"] = round(time.monotonic() - started, 2)
        result["error"] = f"gotestwaf {phase} phase could not be started: {exc}"
        return result

    deadline = time.monotonic() + max(1.0, float(max_sec))
    unbans = 0
    last_unban = time.monotonic()
    contender_id = str(getattr(adapter, "contender_id", "") or "")
    can_unban = (
        adapter is not None
        and contender_id != "baseline"
        and callable(getattr(adapter, "clear_attacker_blocks", None))
    )
    try:
        while process.poll() is None:
            if time.monotonic() >= deadline:
                process.kill()
                result["timed_out"] = True
                break
            if poll_interval_sec > 0:
                time.sleep(poll_interval_sec)
            else:
                time.sleep(0.01)
            if can_unban and (time.monotonic() - last_unban) >= 2.0:
                reachable = True
                if probe_reachable is not None:
                    try:
                        reachable = bool(probe_reachable(base_url))
                    except Exception:
                        reachable = False
                if not reachable and unbans >= 3:
                    process.kill()
                    result["stopped_on_active_ip_ban"] = True
                    break
                try:
                    adapter.clear_attacker_blocks()
                    unbans += 1
                except Exception:
                    pass
                last_unban = time.monotonic()
    finally:
        try:
            out, err = process.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                out, err = process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                out, err = "", ""
        stdout_fh.close()
        stderr_fh.close()
        if not out and stdout_path.is_file():
            out = stdout_path.read_text(encoding="utf-8", errors="replace")
        if not err and stderr_path.is_file():
            err = stderr_path.read_text(encoding="utf-8", errors="replace")
    result["duration_sec"] = round(time.monotonic() - started, 2)
    result["exit_code"] = process.returncode
    result["stdout_tail"] = (out or "").strip()[-300:]
    result["stderr"] = (err or "").strip()[:300]
    result["mid_run_unbans"] = unbans
    result["report_exists"] = report_json.is_file()
    result["csv_exists"] = report_csv.is_file()

    report: dict[str, Any] | None = None
    if report_json.is_file():
        try:
            parsed = json.loads(report_json.read_text(encoding="utf-8", errors="replace"))
            report = parsed if isinstance(parsed, dict) else None
        except (OSError, ValueError) as exc:
            result["error"] = f"gotestwaf {phase} phase report is unreadable: {exc}"
    if report is None and not result["error"]:
        if result["timed_out"]:
            result["error"] = f"gotestwaf {phase} phase timed out after {max_sec}s"
        else:
            result["error"] = f"gotestwaf {phase} phase produced no JSON report"
    csv_data = _parse_gotestwaf_payload_csv(report_csv) if report_csv.is_file() else None
    result["summary"] = summarize_gotestwaf_phase(phase=phase, report=report or {}, csv_data=csv_data)
    if result["timed_out"]:
        result["summary"]["status_accounting_ok"] = False
    return result


def run_gotestwaf_corpus(
    vm: VMController,
    results_dir: Path,
    gotestwaf_bin: Path | None = None,
    adapter: ContenderAdapter | None = None,
    max_sec: int = 240,
    *,
    inter_phase_reset_sec: float = 65.0,
    poll_interval_sec: float = 0.8,
    probe_reachable: Callable[[str], bool] | None = None,
    report_name: str = _GTW_REPORT_NAME,
    target_rate_per_minute: int = 1_000_000,
    target_burst: int = 100_000,
) -> dict[str, Any]:
    """Run the GoTestWAF corpus as separated TP and TN phases with a pure-WAF protocol.

    `max_sec` bounds each phase process individually. `inter_phase_reset_sec` is the
    bounded settle window between the phases (attacker-block clear + sleep). For an
    adapter that supports L7 rate-limit isolation (GeDefense) the six hot-class rate
    limits are raised for the measurement and restored in a finally path; for every
    other adapter the isolation is a no-op and 429 responses are reported as a
    separate rate-limit diagnostic instead of being counted as WAF blocks/passes.
    """
    base_url = vm.cfg.http_base_url
    if probe_reachable is None:
        probe_reachable = _http_probe_reachable
    meta: dict[str, Any] = {
        "available": False,
        "measurement_protocol": "gotestwaf_tp_tn_separated_v1",
        "block_status_codes": list(_GTW_BLOCK_STATUS_CODES),
        "pass_status_codes": list(_GTW_PASS_STATUS_CODES),
        "complete": False,
        "error": "",
        "rate_limit_isolation": rate_limit_isolation_status(adapter),
        "tp_report": None,
        "tn_report": None,
        "rate_limited_tp": None,
        "rate_limited_tn": None,
        "rate_limited_total": None,
        "waf_only_tp": None,
        "waf_only_tn": None,
    }
    if not (gotestwaf_bin and gotestwaf_bin.is_file()):
        meta["error"] = "gotestwaf binary not found"
        return meta

    gtw_root = gotestwaf_bin.parent.parent / "gotestwaf"
    testcases_root = gtw_root / "testcases"
    gtw_work = results_dir / "gotestwaf"
    gtw_work.mkdir(parents=True, exist_ok=True)
    meta["available"] = True
    try:
        staged = stage_gotestwaf_testcases(testcases_root, gtw_work / "_staged_testcases")
    except (BenchmarkError, OSError) as exc:
        meta["error"] = f"gotestwaf test-case staging failed: {exc}"
        return meta
    meta["staged_testcases"] = staged
    tp_dir = gtw_work / "tp"
    tn_dir = gtw_work / "tn"
    meta["tp_report"] = str(tp_dir / f"{report_name}.json")
    meta["tn_report"] = str(tn_dir / f"{report_name}.json")

    isolation = rate_limit_isolation_status(adapter)
    handle: dict[str, Any] | None = None
    isolation_started = False
    restore_payload: dict[str, Any] | None = None
    restore_ok = True
    phases: dict[str, dict[str, Any]] = {}
    error_parts: list[str] = []

    try:
        if isolation["supported"]:
            try:
                handle = adapter.begin_waf_measurement(  # type: ignore[union-attr]
                    target_rate_per_minute=target_rate_per_minute,
                    target_burst=target_burst,
                )
            except Exception as exc:
                isolation = {**isolation, "active": False, "error": str(exc)[:300]}
                meta["rate_limit_isolation"] = isolation
                meta["error"] = f"WAF rate-limit isolation could not be established: {str(exc)[:300]}"
                return meta
            isolation_started = bool(handle.get("active", True))
            isolation = {
                **isolation,
                "active": isolation_started,
                "applied": {key: handle.get(key) for key in _ISOLATION_BEGIN_KEYS if key in handle},
            }
        meta["rate_limit_isolation"] = isolation

        phases["tp"] = _run_gotestwaf_phase(
            phase="tp",
            binary=gotestwaf_bin,
            base_url=base_url,
            gtw_root=gtw_root,
            testcases_path=gtw_work / "_staged_testcases" / "tp",
            report_dir=tp_dir,
            report_name=report_name,
            max_sec=max_sec,
            poll_interval_sec=poll_interval_sec,
            adapter=adapter,
            probe_reachable=probe_reachable,
        )
        meta["phase_reset"] = _reset_measurement_state(adapter, inter_phase_reset_sec, probe_reachable, base_url)
        phases["tn"] = _run_gotestwaf_phase(
            phase="tn",
            binary=gotestwaf_bin,
            base_url=base_url,
            gtw_root=gtw_root,
            testcases_path=gtw_work / "_staged_testcases" / "tn",
            report_dir=tn_dir,
            report_name=report_name,
            max_sec=max_sec,
            poll_interval_sec=poll_interval_sec,
            adapter=adapter,
            probe_reachable=probe_reachable,
        )
    finally:
        if isolation_started:
            try:
                restore_payload = adapter.end_waf_measurement(handle)  # type: ignore[union-attr]
                restore_ok = bool(restore_payload.get("restored", True))
            except Exception as exc:
                restore_payload = {"restored": False, "error": str(exc)[:300]}
                restore_ok = False
            isolation["restore"] = {
                key: restore_payload.get(key) for key in _ISOLATION_RESTORE_KEYS if key in (restore_payload or {})
            }
            isolation["restored"] = restore_ok
            meta["rate_limit_isolation"] = isolation
            meta["restore_ok"] = restore_ok
            if not restore_ok:
                error_parts.append("WAF rate-limit restore failed")

    tp_result = phases.get("tp")
    tn_result = phases.get("tn")
    meta["tp"] = _phase_meta(tp_result)
    meta["tn"] = _phase_meta(tn_result)
    meta["exit_code"] = (tp_result or {}).get("exit_code") if tp_result else None
    meta["exit_codes"] = {"tp": (tp_result or {}).get("exit_code"), "tn": (tn_result or {}).get("exit_code")}
    meta["mid_run_unbans"] = int((tp_result or {}).get("mid_run_unbans") or 0) + int(
        (tn_result or {}).get("mid_run_unbans") or 0
    )
    meta["report_exists"] = bool(
        (tp_result or {}).get("report_exists") and (tn_result or {}).get("report_exists")
    )
    stderr_parts = [str((tp_result or {}).get("stderr") or ""), str((tn_result or {}).get("stderr") or "")]
    meta["stderr"] = " | ".join(part for part in stderr_parts if part)[:300]
    for phase_name in ("tp", "tn"):
        phase_result = phases.get(phase_name) or {}
        if phase_name not in phases:
            error_parts.append(f"GoTestWAF {phase_name.upper()} phase did not run")
        elif phase_result.get("error"):
            error_parts.append(f"GoTestWAF {phase_name.upper()}: {phase_result['error']}")
    if tp_result and tn_result and not (tp_result.get("report_exists") and tn_result.get("report_exists")):
        error_parts.append("GoTestWAF reports are incomplete")

    tp_summary = (tp_result or {}).get("summary") or {}
    tn_summary = (tn_result or {}).get("summary") or {}
    rate_limited_tp = int(((tp_summary.get("status_counts") or {}).get("429")) or 0)
    rate_limited_tn = int(((tn_summary.get("status_counts") or {}).get("429")) or 0)
    rate_limited_total = rate_limited_tp + rate_limited_tn
    tp_sent = int(tp_summary.get("sent") or 0)
    tn_sent = int(tn_summary.get("sent") or 0)
    meta["rate_limited_tp"] = rate_limited_tp
    meta["rate_limited_tn"] = rate_limited_tn
    meta["rate_limited_total"] = rate_limited_total
    meta["rate_limited_ratio_tp"] = round(rate_limited_tp / tp_sent, 4) if tp_sent else None
    meta["rate_limited_ratio_tn"] = round(rate_limited_tn / tn_sent, 4) if tn_sent else None
    waf_only_tp = _waf_only_metrics(tp_summary, "tp") if tp_summary else None
    waf_only_tn = _waf_only_metrics(tn_summary, "tn") if tn_summary else None
    meta["waf_only_tp"] = waf_only_tp
    meta["waf_only_tn"] = waf_only_tn
    meta["waf_only_tp_block_rate"] = (waf_only_tp or {}).get("block_rate")
    meta["waf_only_tn_false_positive_rate"] = (waf_only_tn or {}).get("false_positive_rate")
    meta["waf_only"] = {
        "tp": waf_only_tp,
        "tn": waf_only_tn,
        "rate_limit_isolated": bool(isolation.get("active")),
        "measurement_clean": bool(
            tp_summary.get("status_accounting_ok")
            and tn_summary.get("status_accounting_ok")
            and rate_limited_total == 0
            and (waf_only_tp or {}).get("transport_error", 0) == 0
            and (waf_only_tn or {}).get("transport_error", 0) == 0
        ),
    }
    # Backwards-compatible compact "report" key (old callers saw the parsed GoTestWAF report here).
    meta["report"] = {
        "schema": "vgt-hardred/gotestwaf-separated/v1",
        "tp": {
            "report": meta["tp_report"],
            "sent": tp_sent,
            "blocked": tp_summary.get("blocked"),
            "bypassed": tp_summary.get("bypassed"),
            "unresolved": tp_summary.get("unresolved"),
            "failed": tp_summary.get("failed"),
        },
        "tn": {
            "report": meta["tn_report"],
            "sent": tn_sent,
            "blocked": tn_summary.get("blocked"),
            "bypassed": tn_summary.get("bypassed"),
            "unresolved": tn_summary.get("unresolved"),
            "failed": tn_summary.get("failed"),
        },
    }
    meta["complete"] = not error_parts
    meta["error"] = "; ".join(error_parts)
    meta["updated_utc"] = datetime.now(timezone.utc).isoformat()
    _write_measurement_artifact(gtw_work / "gotestwaf_measurement.json", meta)
    if not restore_ok:
        _write_measurement_artifact(gtw_work / "gotestwaf_measurement_restore_failure.json", meta)
        raise BenchmarkError(
            "GeDefense L7 rate limits could not be restored after the WAF measurement; "
            f"recovery journal: {isolation.get('applied', {}).get('journal', 'on the VM')}"
        )
    return meta
