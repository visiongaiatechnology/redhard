"""GoTestWAF corpus staging, status accounting and phase metadata (split from waf_runner)."""

from __future__ import annotations

import csv
import json
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from vgt_hardred.adapters.base import ContenderAdapter
from vgt_hardred.errors import BenchmarkError


_GTW_BLOCK_STATUS_CODES: tuple[int, ...] = (403,)
_GTW_PASS_STATUS_CODES: tuple[int, ...] = (200, 404)
_GTW_TESTCASE_EXTENSIONS = (".yml", ".yaml")
_GTW_WORKERS = "16"
_GTW_SEND_DELAY_MS = "0"
_GTW_RANDOM_DELAY_MS = "1"  # must be >= 1: gotestwaf calls rand.Intn(RandomDelay)
_GTW_IDLE_CONN_TIMEOUT = "1"
_GTW_REPORT_NAME = "gotestwaf_report"
_ISOLATION_BEGIN_KEYS = (
    "original_rate",
    "applied_rate",
    "changed_rate_keys",
    "guard",
    "revision_before",
    "revision_after",
    "l7_enabled",
    "l7_mode",
    "recovered_previous",
    "journal",
)
_ISOLATION_RESTORE_KEYS = (
    "restored",
    "noop",
    "attempts",
    "guard_changed",
    "revision_after",
    "current_rate",
    "error",
)


def rate_limit_isolation_status(adapter: object | None) -> dict[str, Any]:
    """Harness-side view of the L7 rate-limit isolation an adapter offers.

    `supported=False` means "no-op" (Baseline and every adapter that has no
    authenticated L7 limiter API). `active=True` means a measurement isolation is
    currently applied and the WAF runner must restore it.
    """
    if adapter is None:
        return {"supported": False, "active": False, "noop": True, "contender_id": ""}
    contender_id = str(getattr(adapter, "contender_id", "") or "")
    supported = bool(getattr(adapter, "waf_rate_limit_isolation", False)) and callable(
        getattr(adapter, "begin_waf_measurement", None)
    ) and callable(getattr(adapter, "end_waf_measurement", None))
    active = False
    if supported:
        probe = getattr(adapter, "waf_measurement_active", None)
        if callable(probe):
            try:
                active = bool(probe())
            except Exception:
                active = False
        else:
            active = True
    return {"supported": supported, "active": active, "noop": not supported, "contender_id": contender_id}


def stage_gotestwaf_testcases(testcases_root: Path, output_root: Path) -> dict[str, Any]:
    """Mirror the bundled GoTestWAF corpus into disjoint TP (attack) and TN (false-pos) trees.

    GoTestWAF derives the test-set name from the third-to-last path component, so a
    copied `<set>/<case>.yml` layout is sufficient. The `false` marker matches the
    loader's own `IsTruePositive` rule in third_party/gotestwaf/internal/db/load.go.
    """
    if not testcases_root.is_dir():
        raise BenchmarkError(f"GoTestWAF test-case directory not found: {testcases_root}")
    for phase in ("tp", "tn"):
        target = output_root / phase
        if target.exists():
            shutil.rmtree(target)
        target.mkdir(parents=True, exist_ok=True)
    counts: dict[str, Any] = {"tp": 0, "tn": 0, "tp_sets": [], "tn_sets": []}
    sets: dict[str, set[str]] = {"tp": set(), "tn": set()}
    for path in sorted(testcases_root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in _GTW_TESTCASE_EXTENSIONS:
            continue
        test_set = path.parent.name
        phase = "tn" if "false" in test_set.lower() else "tp"
        destination = output_root / phase / path.relative_to(testcases_root)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)
        counts[phase] += 1
        sets[phase].add(test_set)
    counts["tp_sets"] = sorted(sets["tp"])
    counts["tn_sets"] = sorted(sets["tn"])
    if counts["tp"] == 0:
        raise BenchmarkError(f"no GoTestWAF true-positive test cases staged from {testcases_root}")
    if counts["tn"] == 0:
        raise BenchmarkError(f"no GoTestWAF true-negative (false-pos) test cases staged from {testcases_root}")
    return counts


def _parse_gotestwaf_payload_csv(csv_path: Path) -> dict[str, Any] | None:
    """Read GoTestWAF's per-payload CSV export and return exact response-code counts.

    GoTestWAF writes `<reportName>.csv` for every run (blocked + passed + unresolved
    payloads with their HTTP response code), which is the only complete per-request
    status source. Rows with code 0 are transport-level outcomes (reset/timeout).
    """
    if not csv_path.is_file():
        return None
    try:
        csv.field_size_limit(16 * 1024 * 1024)
        with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as stream:
            reader = csv.DictReader(stream)
            fieldnames = {str(name).strip() for name in (reader.fieldnames or [])}
            if not {"Check Status", "Response Code"}.issubset(fieldnames):
                return None
            codes: dict[str, int] = {}
            rows = 0
            for row in reader:
                rows += 1
                raw_code = str(row.get("Response Code") or "").strip()
                try:
                    code = int(raw_code)
                except ValueError:
                    code = 0
                key = str(code) if code > 0 else "transport_error"
                codes[key] = codes.get(key, 0) + 1
            return {"rows": rows, "codes": codes}
    except OSError:
        return None


def _parse_gotestwaf_json_summary(report: dict[str, Any], phase: str) -> dict[str, int]:
    kind = "true_positive_tests" if phase == "tp" else "true_negative_tests"
    info = (report.get("summary") or {}).get(kind) if isinstance(report.get("summary"), dict) else None
    stats = (info or {}).get("summary") if isinstance(info, dict) else None
    stats = stats if isinstance(stats, dict) else {}

    def _int(name: str) -> int:
        value = stats.get(name)
        if isinstance(value, bool):
            return 0
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    return {
        "sent": _int("total_sent"),
        "blocked": _int("blocked_tests"),
        "bypassed": _int("bypassed_tests"),
        "unresolved": _int("unresolved_tests"),
        "failed": _int("failed_tests"),
    }


def _parse_gotestwaf_json_payload_statuses(report: dict[str, Any], phase: str) -> dict[str, int]:
    """Fallback status histogram from the JSON payload lists (partial: JSON omits success lists)."""
    kind = "true_positive_tests_payloads" if phase == "tp" else "true_negative_tests_payloads"
    payloads = report.get(kind) if isinstance(report.get(kind), dict) else {}
    codes: dict[str, int] = {}
    for bucket in ("blocked", "bypassed", "unresolved", "failed"):
        items = payloads.get(bucket) if isinstance(payloads.get(bucket), list) else []
        for item in items:
            if not isinstance(item, dict):
                continue
            status = item.get("status")
            if isinstance(status, bool) or not isinstance(status, int) or status <= 0:
                key = "transport_error" if bucket == "failed" else "no_status"
            else:
                key = str(status)
            codes[key] = codes.get(key, 0) + 1
    return codes


def summarize_gotestwaf_phase(*, phase: str, report: dict[str, Any], csv_data: dict[str, Any] | None) -> dict[str, Any]:
    """Build the phase summary with exact per-status accounting (200/403/429/other/transport)."""
    summary = _parse_gotestwaf_json_summary(report, phase)
    csv_codes = dict((csv_data or {}).get("codes") or {})
    status_source = "csv_payload_export"
    if not csv_codes:
        csv_codes = _parse_gotestwaf_json_payload_statuses(report, phase)
        status_source = "json_payload_details" if csv_codes else "unavailable"
    status_counts = {
        "200": int(csv_codes.get("200", 0)),
        "403": int(csv_codes.get("403", 0)),
        "429": int(csv_codes.get("429", 0)),
        "other": sum(
            int(count)
            for code, count in csv_codes.items()
            if code not in {"200", "403", "429", "transport_error", "no_status"}
        ),
        "transport_error": int(csv_codes.get("transport_error", 0))
        + int(csv_codes.get("no_status", 0))
        + summary["failed"],
    }
    accounted = sum(status_counts.values())
    sent = summary["sent"]
    kind = "true_positive_tests" if phase == "tp" else "true_negative_tests"
    info = (report.get("summary") or {}).get(kind) if isinstance(report.get("summary"), dict) else {}
    try:
        score = float((info or {}).get("score"))
    except (TypeError, ValueError):
        score = None
    return {
        "phase": phase,
        **summary,
        "status_counts": status_counts,
        "status_source": status_source,
        "status_csv_rows": int((csv_data or {}).get("rows") or 0),
        "status_accounted": accounted,
        "status_accounting_ok": bool(sent > 0 and accounted == sent),
        "block_status_codes": list(_GTW_BLOCK_STATUS_CODES),
        "pass_status_codes": list(_GTW_PASS_STATUS_CODES),
        "blocked_403_crosscheck": bool(summary["blocked"] == status_counts["403"]),
        "go_test_waf_score": score,
    }


def _waf_only_metrics(phase_summary: dict[str, Any], phase: str) -> dict[str, Any]:
    counts = phase_summary.get("status_counts") or {}
    blocked = int(counts.get("403", 0))
    rate_limited = int(counts.get("429", 0))
    passed_200 = int(counts.get("200", 0))
    other_status = int(counts.get("other", 0))
    transport_error = int(counts.get("transport_error", 0))
    requests = int(phase_summary.get("sent", 0))
    denominator = blocked + passed_200 + other_status
    metrics: dict[str, Any] = {
        "phase": phase,
        "requests": requests,
        "blocked_403": blocked,
        "rate_limited_429": rate_limited,
        "passed_200": passed_200,
        "other_non_block_status": other_status,
        "transport_error": transport_error,
        "rate_limited_ratio": round(rate_limited / requests, 4) if requests else None,
        "rate_limited_excluded_from_denominator": True,
        "rate_limit_free": rate_limited == 0,
    }
    if phase == "tp":
        metrics["block_rate"] = round(blocked / denominator, 4) if denominator else None
    else:
        metrics["false_positive_rate"] = round(blocked / denominator, 4) if denominator else None
    return metrics


def _build_gotestwaf_command(
    *,
    binary: Path,
    base_url: str,
    gtw_root: Path,
    testcases_path: Path,
    report_dir: Path,
    report_name: str,
) -> list[str]:
    return [
        str(binary),
        "--url",
        base_url,
        "--configPath",
        str(gtw_root / "config.yaml"),
        "--testCasesPath",
        str(testcases_path),
        "--workers",
        _GTW_WORKERS,
        "--sendDelay",
        _GTW_SEND_DELAY_MS,
        "--randomDelay",
        _GTW_RANDOM_DELAY_MS,
        "--idleConnTimeout",
        _GTW_IDLE_CONN_TIMEOUT,
        # Pure WAF protocol: only a WAF block status counts as blocked, 429 never does.
        "--blockStatusCodes",
        ",".join(str(code) for code in _GTW_BLOCK_STATUS_CODES),
        "--passStatusCodes",
        ",".join(str(code) for code in _GTW_PASS_STATUS_CODES),
        "--noEmailReport",
        "--skipWAFBlockCheck",
        "--skipWAFIdentification",
        "--reportPath",
        str(report_dir),
        "--reportFormat",
        "json",
        "--reportName",
        report_name,
        "--quiet",
    ]


def _reset_measurement_state(
    adapter: ContenderAdapter | None,
    settle_sec: float,
    probe_reachable: Callable[[str], bool] | None,
    base_url: str,
) -> dict[str, Any]:
    """Clear attacker blocks and wait a bounded settle window between TP and TN phases."""
    info: dict[str, Any] = {
        "clear_attempted": False,
        "cleared": False,
        "settle_sec": round(max(0.0, float(settle_sec)), 2),
        "error": "",
        "reset_utc": datetime.now(timezone.utc).isoformat(),
    }
    if adapter is not None and callable(getattr(adapter, "clear_attacker_blocks", None)):
        info["clear_attempted"] = True
        try:
            adapter.clear_attacker_blocks()
            info["cleared"] = True
        except Exception as exc:
            info["error"] = str(exc)[:200]
    try:
        sleep_sec = min(max(0.0, float(settle_sec)), 300.0)
        if sleep_sec > 0:
            time.sleep(sleep_sec)
    except Exception:
        pass
    if probe_reachable is not None:
        try:
            info["probe_reachable_after_reset"] = bool(probe_reachable(base_url))
        except Exception as exc:
            info["probe_error"] = str(exc)[:120]
    return info


def _phase_meta(phase_result: dict[str, Any] | None) -> dict[str, Any] | None:
    if not phase_result:
        return None
    summary = phase_result.get("summary") or {}
    return {
        "exit_code": phase_result.get("exit_code"),
        "duration_sec": phase_result.get("duration_sec"),
        "timed_out": bool(phase_result.get("timed_out")),
        "stopped_on_active_ip_ban": bool(phase_result.get("stopped_on_active_ip_ban")),
        "mid_run_unbans": int(phase_result.get("mid_run_unbans") or 0),
        "report_exists": bool(phase_result.get("report_exists")),
        "csv_exists": bool(phase_result.get("csv_exists")),
        "stderr": phase_result.get("stderr", ""),
        "error": phase_result.get("error", ""),
        "status_source": summary.get("status_source"),
        "status_accounting_ok": summary.get("status_accounting_ok"),
        "status_accounted": summary.get("status_accounted"),
        "sent": summary.get("sent"),
        "blocked": summary.get("blocked"),
        "bypassed": summary.get("bypassed"),
        "unresolved": summary.get("unresolved"),
        "failed": summary.get("failed"),
        "status_counts": summary.get("status_counts") or {},
        "blocked_403_crosscheck": summary.get("blocked_403_crosscheck"),
        "go_test_waf_score": summary.get("go_test_waf_score"),
        "block_status_codes": summary.get("block_status_codes"),
        "pass_status_codes": summary.get("pass_status_codes"),
    }


def _write_measurement_artifact(path: Path, meta: dict[str, Any]) -> None:
    try:
        path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


