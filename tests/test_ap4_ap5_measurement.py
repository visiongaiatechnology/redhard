"""AP4/AP5 verification: WAF TP/TN separation, rate-limit isolation, perf reproducibility.

All tests are hermetic:
  * GoTestWAF is replaced by a fake process that writes report fixtures,
  * the GeDefense adapter's remote script is executed locally against a loopback
    HTTP fake of the authenticated Fabric settings API (no SSH, no VM),
  * the perf runner uses a fake VMController and a fake netbench process.

No live VM, SSH or external network access is performed.
"""

from __future__ import annotations

import copy
import csv
import json
import os
import statistics
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from vgt_hardred.adapters import gedefense
from vgt_hardred.adapters.gedefense import (
    GeDefenseAdapter,
    WafMeasurementIsolationError,
)
from vgt_hardred.errors import BenchmarkError, TransportError, ValidationError
from vgt_hardred.models import PerfMetrics
from vgt_hardred.runners import perf_runner, waf_runner

# ---------------------------------------------------------------------------
# Shared fixtures / fakes
# ---------------------------------------------------------------------------


class _FakeVM:
    """Minimal VMController stand-in for the WAF runner (only cfg.http_base_url is used)."""

    def __init__(self, http_base_url: str = "http://192.168.56.50") -> None:
        self.cfg = SimpleNamespace(http_base_url=http_base_url)


class _RecordingAdapter:
    contender_id = "baseline"

    def __init__(self) -> None:
        self.clear_calls = 0

    def clear_attacker_blocks(self) -> None:
        self.clear_calls += 1


class _IsolationAdapter:
    contender_id = "gedefense"
    waf_rate_limit_isolation = True

    def __init__(self, *, fail_begin: bool = False) -> None:
        self.fail_begin = fail_begin
        self.begin_calls = 0
        self.end_calls = 0
        self.clear_calls = 0
        self.active = False

    def begin_waf_measurement(self, **kwargs: object) -> dict[str, object]:
        self.begin_calls += 1
        if self.fail_begin:
            raise WafMeasurementIsolationError("simulated isolation failure")
        self.active = True
        return {
            "active": True,
            "original_rate": {"client_rate_per_minute": 600},
            "applied_rate": {"client_rate_per_minute": 1_000_000},
            "guard": {"block_score": 90},
            "journal": "/tmp/hardred-work/waf_rate_limit_isolation.json",
        }

    def waf_measurement_active(self) -> bool:
        return self.active

    def end_waf_measurement(self, state: dict[str, object] | None = None) -> dict[str, object]:
        self.end_calls += 1
        self.active = False
        return {"restored": True, "attempts": 1, "noop": False}

    def clear_attacker_blocks(self) -> None:
        self.clear_calls += 1


def _make_fake_gotestwaf(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "harness"
    gtw = root / "third_party" / "gotestwaf"
    for test_set, file_name in (("owasp", "sql-injection.yml"), ("community", "rce.yml"), ("false-pos", "texts.yml")):
        directory = gtw / "testcases" / test_set
        directory.mkdir(parents=True, exist_ok=True)
        (directory / file_name).write_text("payloads: []\nencoders: [Plain]\n", encoding="utf-8")
    (gtw / "config.yaml").write_text("headers: {}\n", encoding="utf-8")
    binary = root / "third_party" / "bin" / "gotestwaf.exe"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text("fake-gotestwaf-binary", encoding="utf-8")
    return binary, gtw


_TP_ROWS = [("passed", 200)] * 5 + [("blocked", 403)] * 3 + [("unresolved", 429), ("unresolved", 400)]
_TN_ROWS = [("passed", 200)] * 2 + [("blocked", 403), ("unresolved", 429)]
_TP_SPEC = {"sent": 10, "blocked": 3, "bypassed": 5, "unresolved": 2, "failed": 0, "rows": _TP_ROWS}
_TN_SPEC = {"sent": 4, "blocked": 1, "bypassed": 2, "unresolved": 1, "failed": 0, "rows": _TN_ROWS}


def _write_report_fixtures(report_dir: Path, report_name: str, phase: str, spec: dict[str, object]) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    kind = "true_positive_tests" if phase == "tp" else "true_negative_tests"
    stats = {
        "total_sent": spec["sent"],
        "resolved_tests": spec["sent"],
        "blocked_tests": spec["blocked"],
        "bypassed_tests": spec["bypassed"],
        "unresolved_tests": spec["unresolved"],
        "failed_tests": spec["failed"],
    }
    document = {
        "date": "Thu Dec 10 22:00:58 2026",
        "project_name": "generic",
        "url": "http://192.168.56.50",
        "score": 50.0,
        "fp": "deadbeef",
        "args": "",
        "summary": {kind: {"score": 42.0, "summary": stats, "api_sec": stats, "app_sec": stats, "test_sets": {}}},
        "true_positive_tests_payloads": {},
        "true_negative_tests_payloads": {},
    }
    (report_dir / f"{report_name}.json").write_text(json.dumps(document), encoding="utf-8")
    with (report_dir / f"{report_name}.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["Payload", "Check Status", "Response Code", "Placeholder", "Encoder", "Set", "Case", "Test Result"])
        for check_status, code in spec["rows"]:
            writer.writerow(["payload", check_status, str(code), "URLParam", "URL", "owasp", "sql-injection", "unknown"])


def _install_fake_popen(monkeypatch: pytest.MonkeyPatch, *, fail_with: Exception | None = None) -> list[dict[str, object]]:
    """Patch subprocess.Popen for the WAF runner and return the captured commands."""

    captured: list[dict[str, object]] = []
    tp_spec = copy.deepcopy(_TP_SPEC)
    tn_spec = copy.deepcopy(_TN_SPEC)

    class _FakePopen:
        def __init__(self, command, stdout=None, stderr=None, text=None) -> None:  # noqa: ANN001
            self.returncode = 0
            if fail_with is not None:
                raise fail_with
            command_list = list(command)
            report_dir = Path(command_list[command_list.index("--reportPath") + 1])
            report_name = command_list[command_list.index("--reportName") + 1]
            testcases_path = Path(command_list[command_list.index("--testCasesPath") + 1])
            phase = testcases_path.name
            spec = tp_spec if phase == "tp" else tn_spec
            _write_report_fixtures(report_dir, report_name, phase, spec)
            captured.append({"command": command_list, "phase": phase})

        def poll(self) -> int:
            return self.returncode

        def communicate(self, timeout=None) -> tuple[str, str]:  # noqa: ANN001
            return "", ""

        def kill(self) -> None:
            self.returncode = -9

    monkeypatch.setattr(waf_runner.subprocess, "Popen", _FakePopen)
    return captured


# ---------------------------------------------------------------------------
# (a) GoTestWAF TP/TN separation, 403-only protocol, 429 kept separate
# ---------------------------------------------------------------------------


def test_gotestwaf_tp_tn_separated_with_403_only_and_rate_limit_diagnostic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, gtw_root = _make_fake_gotestwaf(tmp_path)
    captured = _install_fake_popen(monkeypatch)
    adapter = _RecordingAdapter()
    results_dir = tmp_path / "results"

    meta = waf_runner.run_gotestwaf_corpus(
        _FakeVM(),
        results_dir,
        binary,
        adapter=adapter,
        max_sec=30,
        inter_phase_reset_sec=0.0,
        poll_interval_sec=0.0,
        probe_reachable=lambda _url: True,
    )

    assert meta["available"] is True
    assert meta["measurement_protocol"] == "gotestwaf_tp_tn_separated_v1"
    assert [entry["phase"] for entry in captured] == ["tp", "tn"], "TP and TN must be separate processes"

    staged = results_dir / "gotestwaf" / "_staged_testcases"
    assert (staged / "tp" / "owasp" / "sql-injection.yml").is_file()
    assert (staged / "tp" / "community" / "rce.yml").is_file()
    assert not (staged / "tp" / "false-pos").exists()
    assert (staged / "tn" / "false-pos" / "texts.yml").is_file()
    assert not (staged / "tn" / "owasp").exists()
    assert meta["staged_testcases"] == {
        "tp": 2,
        "tn": 1,
        "tp_sets": ["community", "owasp"],
        "tn_sets": ["false-pos"],
    }

    for entry in captured:
        command = entry["command"]
        assert command[command.index("--blockStatusCodes") + 1] == "403"
        assert "429" not in command[command.index("--blockStatusCodes") + 1]
        assert command[command.index("--passStatusCodes") + 1] == "200,404"
        assert "--blockConnReset" not in command
        assert Path(command[command.index("--testCasesPath") + 1]).name == entry["phase"]

    tp_report = Path(meta["tp_report"])
    tn_report = Path(meta["tn_report"])
    assert tp_report == results_dir / "gotestwaf" / "tp" / "gotestwaf_report.json"
    assert tn_report == results_dir / "gotestwaf" / "tn" / "gotestwaf_report.json"
    assert tp_report.is_file() and tn_report.is_file()
    assert meta["report_exists"] is True
    assert meta["complete"] is True
    assert meta["error"] == ""

    assert meta["tp"]["sent"] == 10
    assert meta["tp"]["blocked"] == 3
    assert meta["tp"]["bypassed"] == 5
    assert meta["tp"]["unresolved"] == 2
    assert meta["tp"]["status_source"] == "csv_payload_export"
    assert meta["tp"]["status_counts"] == {"200": 5, "403": 3, "429": 1, "other": 1, "transport_error": 0}
    assert meta["tp"]["status_accounting_ok"] is True
    assert meta["tp"]["blocked_403_crosscheck"] is True

    assert meta["tn"]["sent"] == 4
    assert meta["tn"]["blocked"] == 1
    assert meta["tn"]["status_counts"] == {"200": 2, "403": 1, "429": 1, "other": 0, "transport_error": 0}
    assert meta["tn"]["status_accounting_ok"] is True

    # Rate limiting is its own diagnostic and never folded into TP/TN WAF classes.
    assert meta["rate_limited_tp"] == 1
    assert meta["rate_limited_tn"] == 1
    assert meta["rate_limited_total"] == 2
    assert meta["rate_limited_ratio_tp"] == 0.1
    assert meta["rate_limited_ratio_tn"] == 0.25

    # Pure-WAF metrics exclude 429 and other non-block statuses from the denominator.
    assert meta["waf_only_tp"]["blocked_403"] == 3
    assert meta["waf_only_tp"]["rate_limited_429"] == 1
    assert meta["waf_only_tp"]["block_rate"] == round(3 / 9, 4)
    assert meta["waf_only_tn"]["blocked_403"] == 1
    assert meta["waf_only_tn"]["false_positive_rate"] == round(1 / 3, 4)
    assert meta["waf_only_tp_block_rate"] == round(3 / 9, 4)
    assert meta["waf_only_tn_false_positive_rate"] == round(1 / 3, 4)
    assert meta["waf_only"]["measurement_clean"] is False  # fixture contains deliberate 429s

    # Baseline-style adapter: no rate-limit isolation, but the between-phase reset ran.
    assert meta["rate_limit_isolation"]["supported"] is False
    assert meta["rate_limit_isolation"]["noop"] is True
    assert meta["phase_reset"]["clear_attempted"] is True
    assert meta["phase_reset"]["cleared"] is True
    assert meta["phase_reset"]["settle_sec"] == 0.0
    assert adapter.clear_calls >= 1

    measurement = results_dir / "gotestwaf" / "gotestwaf_measurement.json"
    assert measurement.is_file()
    persisted = json.loads(measurement.read_text(encoding="utf-8"))
    assert persisted["rate_limited_total"] == 2
    assert persisted["waf_only_tp"]["blocked_403"] == 3


def test_gotestwaf_rate_limit_isolation_active_is_applied_and_restored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, _gtw_root = _make_fake_gotestwaf(tmp_path)
    _install_fake_popen(monkeypatch)
    adapter = _IsolationAdapter()

    meta = waf_runner.run_gotestwaf_corpus(
        _FakeVM(),
        tmp_path / "results",
        binary,
        adapter=adapter,
        max_sec=30,
        inter_phase_reset_sec=0.0,
        poll_interval_sec=0.0,
        probe_reachable=lambda _url: True,
    )

    assert adapter.begin_calls == 1
    assert adapter.end_calls == 1, "isolation must be restored in the finally path"
    isolation = meta["rate_limit_isolation"]
    assert isolation["supported"] is True
    assert isolation["active"] is True
    assert isolation["restored"] is True
    assert isolation["applied"]["original_rate"] == {"client_rate_per_minute": 600}
    assert meta["restore_ok"] is True
    assert meta["complete"] is True


def test_gotestwaf_aborts_when_isolation_cannot_be_established(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, _gtw_root = _make_fake_gotestwaf(tmp_path)
    captured = _install_fake_popen(monkeypatch)
    adapter = _IsolationAdapter(fail_begin=True)

    meta = waf_runner.run_gotestwaf_corpus(
        _FakeVM(),
        tmp_path / "results",
        binary,
        adapter=adapter,
        max_sec=30,
        inter_phase_reset_sec=0.0,
        poll_interval_sec=0.0,
        probe_reachable=lambda _url: True,
    )

    assert captured == [], "no GoTestWAF process may run without the isolation"
    assert meta["available"] is True
    assert meta["complete"] is False
    assert "isolation" in meta["error"].lower()
    assert meta["rate_limit_isolation"]["active"] is False
    assert adapter.end_calls == 0


def test_gotestwaf_restores_isolation_when_a_phase_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, _gtw_root = _make_fake_gotestwaf(tmp_path)
    _install_fake_popen(monkeypatch, fail_with=OSError("simulated spawn failure"))
    adapter = _IsolationAdapter()

    meta = waf_runner.run_gotestwaf_corpus(
        _FakeVM(),
        tmp_path / "results",
        binary,
        adapter=adapter,
        max_sec=5,
        inter_phase_reset_sec=0.0,
        poll_interval_sec=0.0,
        probe_reachable=lambda _url: True,
    )

    assert adapter.begin_calls == 1
    assert adapter.end_calls == 1, "phase failure still has to restore the rate limits"
    assert meta["complete"] is False
    assert "could not be started" in meta["error"]
    assert meta["rate_limit_isolation"]["restored"] is True


def test_rate_limit_isolation_status_helper_noop_semantics() -> None:
    class _PlainAdapter:
        contender_id = "baseline"

    class _CapableAdapter:
        contender_id = "gedefense"
        waf_rate_limit_isolation = True

        def begin_waf_measurement(self, **kwargs: object) -> dict[str, object]:
            return {"active": True}

        def end_waf_measurement(self, state: dict[str, object] | None = None) -> dict[str, object]:
            return {"restored": True}

        def waf_measurement_active(self) -> bool:
            return False

    assert waf_runner.rate_limit_isolation_status(None) == {
        "supported": False,
        "active": False,
        "noop": True,
        "contender_id": "",
    }
    plain = waf_runner.rate_limit_isolation_status(_PlainAdapter())
    assert plain["supported"] is False
    assert plain["noop"] is True
    assert plain["active"] is False
    capable = waf_runner.rate_limit_isolation_status(_CapableAdapter())
    assert capable["supported"] is True
    assert capable["noop"] is False
    assert capable["active"] is False


def test_gotestwaf_hard_fails_when_rate_limits_cannot_be_restored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, _gtw_root = _make_fake_gotestwaf(tmp_path)
    _install_fake_popen(monkeypatch)

    class _RestoreFailingAdapter(_IsolationAdapter):
        def end_waf_measurement(self, state: dict[str, object] | None = None) -> dict[str, object]:
            self.end_calls += 1
            self.active = False
            raise WafMeasurementIsolationError("simulated restore failure; recovery journal kept")

    adapter = _RestoreFailingAdapter()
    with pytest.raises(BenchmarkError) as excinfo:
        waf_runner.run_gotestwaf_corpus(
            _FakeVM(),
            tmp_path / "results",
            binary,
            adapter=adapter,
            max_sec=30,
            inter_phase_reset_sec=0.0,
            poll_interval_sec=0.0,
            probe_reachable=lambda _url: True,
        )

    # A raised rate limit that cannot be restored is a hard measurement failure, never silent.
    assert "restore" in str(excinfo.value).lower()
    assert adapter.end_calls == 1
    failure_artifact = tmp_path / "results" / "gotestwaf" / "gotestwaf_measurement_restore_failure.json"
    assert failure_artifact.is_file()
    payload = json.loads(failure_artifact.read_text(encoding="utf-8"))
    assert payload["restore_ok"] is False
    assert payload["rate_limit_isolation"]["restored"] is False


# ---------------------------------------------------------------------------
# (b) GeDefense adapter: raise only rate limits, restore on success/exception
# ---------------------------------------------------------------------------


_L7_FIXTURE: dict[str, object] = {
    "enabled": True,
    "mode": "block",
    "socket": "/run/vgt/gedefense-l7.sock",
    "max_concurrent": 128,
    "request_timeout_millis": 500,
    "max_envelope_bytes": 2_097_152,
    "max_body_bytes": 1_048_576,
    "max_upload_bytes": 1_048_576,
    "max_uri_bytes": 8_192,
    "max_header_bytes": 32_768,
    "max_headers": 64,
    "max_value_bytes": 8_192,
    "max_inspection_bytes": 4_194_304,
    "max_decoded_values": 512,
    "max_decode_depth": 4,
    "max_json_depth": 32,
    "max_form_fields": 512,
    "max_multipart_parts": 64,
    "alert_score": 40,
    "block_score": 90,
    "client_rate_per_minute": 600,
    "client_rate_burst": 100,
    "sensitive_rate_per_minute": 30,
    "sensitive_rate_burst": 10,
    "sensitive_global_rate_per_minute": 300,
    "sensitive_global_rate_burst": 50,
    "max_tracked_clients": 65_536,
    "sensitive_paths": ["/admin"],
    "require_peer_credentials": False,
    "allowed_peer_uids": [],
    "allowed_peer_gids": [],
    "socket_group": "",
    "inline_enabled": False,
    "inline_socket": "",
    "inline_upstream": "",
    "inline_max_response_bytes": 65_536,
    "tls_enabled": True,
    "tls_allowed_domains": [],
    "tls_flood_threshold": 15,
    "tls_sni_strike_threshold": 10,
    "tls_anti_spoof": True,
    "tls_max_client_hello_bytes": 65_536,
    "tls_ja3_file": "",
    "tls_ja3_reload": False,
    "tls_unknown_fingerprint": "allow",
    "tls_unknown_fingerprint_score": 35,
    "rules": [
        {
            "id": "L7.SQLI.UNION_SELECT",
            "enabled": True,
            "score": 100,
            "confidence": 90,
            "alert_only": False,
        }
    ],
}
_RATE_FIELDS = (
    "client_rate_per_minute",
    "client_rate_burst",
    "sensitive_rate_per_minute",
    "sensitive_rate_burst",
    "sensitive_global_rate_per_minute",
    "sensitive_global_rate_burst",
)
_GUARD_FIELDS = ("enabled", "mode", "alert_score", "block_score", "enforce_rules", "rules")
_TEST_TOKEN = "unit-test-token"


class _SettingsState:
    def __init__(self, l7: dict[str, object], revision: int = 7) -> None:
        self.lock = threading.Lock()
        self.l7 = copy.deepcopy(l7)
        self.revision = revision
        self.puts: list[dict[str, object]] = []
        self.request_ids: list[str] = []
        self.fail_next_put: int | None = None
        self.corrupt_guard_on_next_put = False
        self.corrupt_field_on_next_put: str | None = None
        self.unauthorized_requests = 0
        self.network: dict[str, object] = {
            "network": {},
            "management_allowlist": ["10.0.0.0/8"],
        }
        self.temporary_allowlist: set[str] = set()

    def snapshot(self) -> tuple[int, dict[str, object]]:
        with self.lock:
            return self.revision, copy.deepcopy(self.l7)

    def network_snapshot(self) -> tuple[int, dict[str, object]]:
        with self.lock:
            return self.revision, copy.deepcopy(self.network)

    def record_put(self, body: dict[str, object]) -> tuple[int, dict[str, object]]:
        with self.lock:
            if self.fail_next_put is not None:
                status = self.fail_next_put
                self.fail_next_put = None
                return status, {}
            if int(body.get("expected_revision", -1)) != self.revision:
                return 409, {}
            settings = copy.deepcopy(body["settings"])
            self.puts.append(copy.deepcopy(settings))
            applied = copy.deepcopy(settings)
            if self.corrupt_guard_on_next_put:
                applied["block_score"] = int(applied["block_score"]) + 1
                self.corrupt_guard_on_next_put = False
            elif self.corrupt_field_on_next_put:
                field = self.corrupt_field_on_next_put
                applied[field] = int(applied[field]) + 1
                self.corrupt_field_on_next_put = None
            self.l7 = applied
            self.revision += 1
            return 200, dict(applied)


class _SettingsHandler(BaseHTTPRequestHandler):
    server: "_SettingsServer"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        return

    def _respond(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        if self.headers.get("Authorization") == f"Bearer {_TEST_TOKEN}":
            return True
        with self.server.state.lock:
            self.server.state.unauthorized_requests += 1
        self._respond(401, {"error": "authorization required"})
        return False

    def do_GET(self) -> None:  # noqa: N802 - stdlib signature
        if not self._authorized():
            return
        if self.path == "/api/v1/settings/network":
            revision, network = self.server.state.network_snapshot()
            self._respond(200, {"revision": revision, "updated_at": "2026-12-10T00:00:00Z", "settings": network})
            return
        if self.path != "/api/v1/settings":
            self._respond(404, {"error": "not found"})
            return
        revision, l7 = self.server.state.snapshot()
        self._respond(200, {"revision": revision, "updated_at": "2026-12-10T00:00:00Z", "l7": l7})

    def do_POST(self) -> None:  # noqa: N802 - stdlib signature
        if not self._authorized():
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        target = str(body.get("target") or "")
        with self.server.state.lock:
            allowlist = self.server.state.network["management_allowlist"]
            if self.path == "/api/v1/allowlist/temporary":
                if target in allowlist:
                    self._respond(200, {"target": target, "temporary": target in self.server.state.temporary_allowlist,
                                        "added": False, "present": True})
                    return
                allowlist.append(target)
                self.server.state.temporary_allowlist.add(target)
                self._respond(201, {"target": target, "temporary": True, "added": True, "present": True})
                return
            if self.path == "/api/v1/allowlist/temporary/remove":
                if target not in self.server.state.temporary_allowlist:
                    self._respond(404, {"error": "not temporary"})
                    return
                self.server.state.temporary_allowlist.discard(target)
                while target in allowlist:
                    allowlist.remove(target)
                self._respond(200, {"target": target, "temporary": True, "present": False})
                return
        self._respond(404, {"error": "not found"})

    def do_PUT(self) -> None:  # noqa: N802 - stdlib signature
        if not self._authorized():
            return
        if self.path == "/api/v1/settings/network":
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            with self.server.state.lock:
                if int(body.get("expected_revision", -1)) != self.server.state.revision:
                    self._respond(409, {"error": "revision conflict"})
                    return
                self.server.state.network = copy.deepcopy(body["settings"])
                self.server.state.revision += 1
                applied = copy.deepcopy(self.server.state.network)
            self._respond(200, {"module": "network", "revision": self.server.state.revision,
                                "updated_at": "2026-12-10T00:00:01Z", "apply_state": "applied",
                                "source": "encrypted-runtime-settings", "settings": applied})
            return
        if self.path != "/api/v1/settings/l7":
            self._respond(404, {"error": "not found"})
            return
        request_id = self.headers.get("X-VGT-Request-ID") or ""
        with self.server.state.lock:
            self.server.state.request_ids.append(request_id)
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        status, applied = self.server.state.record_put(body)
        if status != 200:
            self._respond(status, {"error": f"injected status {status}"})
            return
        self._respond(
            200,
            {
                "module": "l7",
                "revision": self.server.state.revision,
                "updated_at": "2026-12-10T00:00:01Z",
                "apply_state": "applied",
                "source": "encrypted-runtime-settings",
                "settings": applied,
            },
        )


class _SettingsServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, state: _SettingsState) -> None:
        super().__init__(("127.0.0.1", 0), _SettingsHandler)
        self.state = state


@pytest.fixture()
def settings_server():
    state = _SettingsState(_L7_FIXTURE)
    server = _SettingsServer(state)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _ScriptRunnerVM:
    """Executes the adapter's remote script locally against the loopback settings server."""

    def __init__(self, server: _SettingsServer, work_dir: Path, *, fail_transport: bool = False) -> None:
        self.cfg = SimpleNamespace(remote_work_dir=str(work_dir))
        self._port = server.server_port
        self._fail_transport = fail_transport
        self.ssh_calls: list[tuple[str, int]] = []

    def ssh(self, command: str, timeout_sec: int = 60, stdin_text: str | None = None) -> tuple[int, str, str]:
        self.ssh_calls.append((command, timeout_sec))
        if self._fail_transport:
            raise TransportError("simulated SSH transport failure")
        assert stdin_text is not None, "adapter must send the script over stdin"
        assert gedefense._REMOTE_TOKEN_SNIPPET in stdin_text, "token snippet vanished from the remote script"
        script = stdin_text.replace(gedefense._REMOTE_TOKEN_SNIPPET, f'token = "{_TEST_TOKEN}"')
        env = {**os.environ, "GD_API_PORT": str(self._port)}
        proc = subprocess.run(
            [sys.executable, "-"],
            input=script,
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr


def test_remote_token_snippet_is_present_for_the_fake_transport() -> None:
    assert gedefense._REMOTE_TOKEN_SNIPPET in gedefense._REMOTE_RATE_LIMIT_PY


def test_adapter_full_lifecycle(tmp_path: Path, settings_server) -> None:
    server, store = settings_server
    original = copy.deepcopy(store.l7)
    vm = _ScriptRunnerVM(server, tmp_path / "remote-work")
    adapter = GeDefenseAdapter(vm)

    state = adapter.begin_waf_measurement(target_rate_per_minute=1_000_000, target_burst=100_000)

    assert state["active"] is True
    assert adapter.waf_measurement_active() is True
    assert state["original_rate"] == {key: original[key] for key in _RATE_FIELDS}
    assert state["applied_rate"] == {
        "client_rate_per_minute": 1_000_000,
        "client_rate_burst": 100_000,
        "sensitive_rate_per_minute": 1_000_000,
        "sensitive_rate_burst": 100_000,
        "sensitive_global_rate_per_minute": 1_000_000,
        "sensitive_global_rate_burst": 100_000,
    }
    assert len(state["changed_rate_keys"]) == len(_RATE_FIELDS)
    assert state["changed_keys"] == sorted(_RATE_FIELDS)
    assert state["unexpected_changed_keys"] == []
    assert state["guard"] == {key: original.get(key) for key in _GUARD_FIELDS}
    assert state["l7_enabled"] is True
    assert state["l7_mode"] == "block"

    # Only the six L7 limiter fields may differ from the original namespace.
    raised = copy.deepcopy(store.l7)
    changed = sorted(key for key in set(original) | set(raised) if original.get(key) != raised.get(key))
    assert changed == sorted(_RATE_FIELDS)
    for field in _GUARD_FIELDS:
        assert raised.get(field) == original.get(field), f"WAF field {field} must not change"
    assert len(store.puts) == 1
    assert store.puts[0]["mode"] == "block"
    assert store.puts[0]["block_score"] == original["block_score"]
    assert store.unauthorized_requests == 0
    assert all(request_id for request_id in store.request_ids)
    assert len(set(store.request_ids)) == len(store.request_ids), "request IDs must be unique (replay guard)"

    # Idempotent begin: cached isolation state, no second mutation.
    again = adapter.begin_waf_measurement()
    assert again["reused"] is True
    assert len(store.puts) == 1

    status = adapter.waf_measurement_status()
    assert status["ok"] is True
    assert status["journal_present"] is True
    assert status["rate"] == state["applied_rate"]

    journal_path = tmp_path / "remote-work" / gedefense._RATE_LIMIT_JOURNAL_NAME
    assert journal_path.is_file()

    restored = adapter.end_waf_measurement()
    assert restored["ok"] is True
    assert restored["restored"] is True
    assert adapter.waf_measurement_active() is False
    assert store.l7 == original, "the exact original L7 namespace must be restored"
    assert not journal_path.exists()

    # Idempotent end: no further mutation, still reports restored.
    puts_before = len(store.puts)
    noop = adapter.end_waf_measurement()
    assert noop["ok"] is True
    assert noop["restored"] is True
    assert noop["noop"] is True
    assert len(store.puts) == puts_before

    flattened = json.dumps([state, restored, status, noop], default=str)
    assert _TEST_TOKEN not in flattened, "the dashboard token must never be part of harness metadata"


def test_adapter_restores_rate_limits_when_waf_guard_field_changes(tmp_path: Path, settings_server) -> None:
    server, state = settings_server
    original = copy.deepcopy(_L7_FIXTURE)
    state.corrupt_guard_on_next_put = True
    vm = _ScriptRunnerVM(server, tmp_path / "remote-work")
    adapter = GeDefenseAdapter(vm)

    with pytest.raises(WafMeasurementIsolationError) as excinfo:
        adapter.begin_waf_measurement()

    message = str(excinfo.value)
    assert "invariant" in message.lower()
    assert adapter.waf_measurement_active() is False
    assert {key: state.l7[key] for key in _RATE_FIELDS} == {key: original[key] for key in _RATE_FIELDS}
    assert not (tmp_path / "remote-work" / gedefense._RATE_LIMIT_JOURNAL_NAME).exists()
    # The injected external guard change is preserved (the adapter only owns the rate limits),
    # but it was detected and abortet the measurement.
    assert state.l7["block_score"] == original["block_score"] + 1
    assert len(state.puts) == 2, "raise attempt + mandatory restore attempt"


def test_adapter_restores_rate_limits_on_unexpected_settings_drift(tmp_path: Path, settings_server) -> None:
    server, store = settings_server
    original_rate = {key: store.l7[key] for key in _RATE_FIELDS}
    store.corrupt_field_on_next_put = "max_uri_bytes"
    vm = _ScriptRunnerVM(server, tmp_path / "remote-work")
    adapter = GeDefenseAdapter(vm)

    with pytest.raises(WafMeasurementIsolationError) as excinfo:
        adapter.begin_waf_measurement()

    assert "invariant" in str(excinfo.value).lower()
    assert adapter.waf_measurement_active() is False
    assert {key: store.l7[key] for key in _RATE_FIELDS} == original_rate
    assert store.l7["max_uri_bytes"] == _L7_FIXTURE["max_uri_bytes"] + 1  # external drift is not ours to revert
    assert not (tmp_path / "remote-work" / gedefense._RATE_LIMIT_JOURNAL_NAME).exists()
    assert len(store.puts) == 2


def test_adapter_retries_revision_conflict(tmp_path: Path, settings_server) -> None:
    server, state = settings_server
    state.fail_next_put = 409
    vm = _ScriptRunnerVM(server, tmp_path / "remote-work")
    adapter = GeDefenseAdapter(vm)

    state_out = adapter.begin_waf_measurement()
    assert state_out["active"] is True
    assert len(state.puts) == 1
    adapter.end_waf_measurement()


def test_adapter_keeps_journal_when_restore_cannot_be_verified(tmp_path: Path, settings_server) -> None:
    server, _store = settings_server
    vm = _ScriptRunnerVM(server, tmp_path / "remote-work")
    adapter = GeDefenseAdapter(vm)
    adapter.begin_waf_measurement()
    journal_path = tmp_path / "remote-work" / gedefense._RATE_LIMIT_JOURNAL_NAME
    assert journal_path.is_file()

    # Unreachable settings API: the restore must fail loudly and keep the journal for recovery.
    server.shutdown()
    server.server_close()
    with pytest.raises(WafMeasurementIsolationError) as excinfo:
        adapter.end_waf_measurement()
    assert "restore" in str(excinfo.value).lower()
    assert journal_path.is_file(), "recovery journal must survive an unverified restore"
    assert adapter.waf_measurement_active() is True


def test_adapter_fails_closed_without_transport(tmp_path: Path, settings_server) -> None:
    server, _state = settings_server
    vm = _ScriptRunnerVM(server, tmp_path / "remote-work", fail_transport=True)
    adapter = GeDefenseAdapter(vm)

    with pytest.raises(WafMeasurementIsolationError):
        adapter.begin_waf_measurement()
    assert adapter.waf_measurement_active() is False


def test_adapter_rejects_invalid_targets_without_touching_the_vm() -> None:
    vm = SimpleNamespace(cfg=SimpleNamespace(remote_work_dir="/tmp/hardred-work"))
    adapter = GeDefenseAdapter(vm)
    for target in (0, -1, 1_000_001, True, 1.5):
        with pytest.raises(ValidationError):
            adapter.begin_waf_measurement(target_rate_per_minute=target)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            adapter.begin_waf_measurement(target_burst=target)  # type: ignore[arg-type]
    assert adapter.waf_measurement_active() is False


def test_adapter_end_is_noop_when_no_isolation_was_applied(tmp_path: Path, settings_server) -> None:
    server, state = settings_server
    original = copy.deepcopy(state.l7)
    vm = _ScriptRunnerVM(server, tmp_path / "remote-work")
    adapter = GeDefenseAdapter(vm)

    result = adapter.end_waf_measurement()
    assert result["ok"] is True
    assert result["restored"] is True
    assert result["noop"] is True
    assert state.l7 == original
    assert state.puts == []


# ---------------------------------------------------------------------------
# (c) perf runner: warm-up, median of N runs, environment metadata
# ---------------------------------------------------------------------------


class _PerfFakeVM:
    def __init__(
        self,
        *,
        env_document: dict[str, object] | None = None,
        env_fail: bool = False,
        io_ok: bool = True,
    ) -> None:
        self.cfg = SimpleNamespace(http_base_url="http://192.168.56.50")
        self.env_document = env_document
        self.env_fail = env_fail
        self.io_ok = io_ok
        self.ssh_calls: list[str] = []

    def ssh(self, command: str, timeout_sec: int = 60, stdin_text: str | None = None) -> tuple[int, str, str]:
        text = stdin_text or ""
        self.ssh_calls.append(text[:64])
        if "scaling_governor" in text:
            if self.env_fail:
                raise TransportError("simulated VM environment failure")
            document = self.env_document or _VM_ENV_DOCUMENT
            return 0, json.dumps(document), ""
        if "fio_iops" in text:
            if not self.io_ok:
                return 1, "", "simulated io failure"
            return 0, json.dumps({"sysbench_eps": 111.0, "fio_iops": 222.0, "fio_p99_ms": 3.3}), ""
        return 1, "", "unexpected ssh command"

    def read_process_stats(self, service_names: list[str]) -> tuple[float, float, float]:
        return 12.5, 3.5, 500.0


_VM_ENV_DOCUMENT = {
    "status": "OK",
    "load_1m": 0.5,
    "load_5m": 0.4,
    "load_15m": 0.3,
    "cpu_count": 4,
    "mem_total_mib": 8000.0,
    "mem_used_mib": 2000.0,
    "cpu_governor": "performance",
    "cpu_governors": ["performance"],
    "error": "",
}

_HOST_ENV_DOCUMENT = {
    "status": "OK",
    "platform": "win32",
    "cpu_count": 12,
    "cpu_util_pct": 12.5,
    "mem_used_pct": 40.0,
    "load_1m": None,
    "error": "",
}


def _netbench_sample(rps: float) -> dict[str, float]:
    return {
        "rps": rps,
        "p50_ms": rps / 10.0,
        "p95_ms": rps / 5.0,
        "p99_ms": rps / 4.0,
        "ok_2xx": 36,
        "transport_errors": 0,
        "server_5xx": 0,
    }


def _install_fake_netbench(monkeypatch: pytest.MonkeyPatch, samples: list[object]) -> list[list[str]]:
    calls: list[list[str]] = []

    def _fake_run(args, **kwargs):  # noqa: ANN001
        calls.append([str(arg) for arg in args])
        sample = samples[min(len(calls) - 1, len(samples) - 1)]
        if isinstance(sample, Exception):
            raise sample
        return SimpleNamespace(returncode=0, stdout=json.dumps(sample), stderr="")

    monkeypatch.setattr(perf_runner.subprocess, "run", _fake_run)
    return calls


def _make_netbench_binary(tmp_path: Path) -> Path:
    binary = tmp_path / "hardred-netbench.exe"
    binary.write_text("fake-netbench", encoding="utf-8")
    return binary


def test_perf_warmup_then_median_of_three_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(perf_runner, "collect_host_environment", lambda: dict(_HOST_ENV_DOCUMENT))
    warmup = _netbench_sample(9999.0)
    measured = [_netbench_sample(100.0), _netbench_sample(110.0), _netbench_sample(120.0)]
    calls = _install_fake_netbench(monkeypatch, [warmup, *measured])
    vm = _PerfFakeVM()

    metrics = perf_runner.run_perf_domain(
        vm,
        SimpleNamespace(service_names=lambda: ["gedefense-control"]),
        _make_netbench_binary(tmp_path),
        hardening_index=77,
        lsm_active=["bpf", "apparmor"],
        warmup_runs=1,
        measurement_runs=3,
    )

    assert len(calls) == 4, "one discarded warm-up + three measured sub-runs"
    assert calls[0][calls[0].index("-requests") + 1] == "36"
    assert calls[0][calls[0].index("-concurrency") + 1] == "8"
    assert metrics.http_runs == 3
    assert metrics.http_warmup_runs == 1
    assert metrics.http_bench_status == "OK"
    assert metrics.http_rps == 110.0
    assert metrics.http_p50_ms == round(statistics.median([10.0, 11.0, 12.0]), 4)
    assert metrics.http_p95_ms == round(statistics.median([20.0, 22.0, 24.0]), 4)
    assert metrics.http_p99_ms == round(statistics.median([25.0, 27.5, 30.0]), 4)
    assert metrics.http_ok == 36
    assert metrics.http_errors == 0
    assert len(metrics.http_runs_detail) == 3
    assert all(run["rps"] != 9999.0 for run in metrics.http_runs_detail), "warm-up must be discarded"

    # Environment metadata (VM load/cpu governor + host load) is present and honest.
    assert metrics.cpu_governor == "performance"
    assert metrics.vm_environment_status == "OK"
    assert metrics.vm_load_1m == 0.5
    assert metrics.vm_load_5m == 0.4
    assert metrics.vm_load_15m == 0.3
    assert metrics.vm_cpu_count == 4
    assert metrics.vm_mem_total_mib == 8000.0
    assert metrics.host_environment_status == "OK"
    assert metrics.host_cpu_util_pct == 12.5
    assert metrics.host_mem_used_pct == 40.0
    assert metrics.host_cpu_count == 12
    assert metrics.perf_environment["http_bench"]["aggregation"] == "median"
    assert metrics.perf_environment["http_bench"]["measurement_runs_used"] == 3
    assert metrics.perf_environment["http_bench"]["warmup_runs_completed"] == 1
    assert metrics.perf_environment["vm"]["cpu_governor"] == "performance"
    assert metrics.perf_environment["schema"] == "vgt-hardred/perf-environment/v1"

    # Existing metric fields stay intact.
    assert metrics.lynis_hardening_index == 77
    assert metrics.lsm_active == ["bpf", "apparmor"]
    assert metrics.security_rss_mib == 12.5
    assert metrics.security_cpu_pct == 3.5
    assert metrics.system_mem_used_mib == 500.0
    assert metrics.sysbench_events_per_sec == 111.0
    assert metrics.fio_randwrite_iops == 222.0
    assert metrics.fio_randwrite_lat_p99_ms == 3.3

    # Serialized scorecards stay loadable (additive fields with defaults).
    roundtrip = PerfMetrics(**metrics.to_dict())
    assert roundtrip.http_rps == 110.0
    assert roundtrip.cpu_governor == "performance"


def test_perf_runs_are_configurable_via_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(perf_runner, "collect_host_environment", lambda: dict(_HOST_ENV_DOCUMENT))
    monkeypatch.setenv("VGT_HARDRED_PERF_RUNS", "2")
    monkeypatch.setenv("VGT_HARDRED_PERF_WARMUP", "0")
    calls = _install_fake_netbench(monkeypatch, [_netbench_sample(50.0), _netbench_sample(60.0)])
    metrics = perf_runner.run_perf_domain(
        _PerfFakeVM(),
        SimpleNamespace(service_names=lambda: ["gedefense-control"]),
        _make_netbench_binary(tmp_path),
        hardening_index=0,
        lsm_active=[],
    )
    assert len(calls) == 2
    assert metrics.http_runs == 2
    assert metrics.http_warmup_runs == 0
    assert metrics.http_rps == 55.0


def test_perf_environment_values_are_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(perf_runner, "collect_host_environment", lambda: dict(_HOST_ENV_DOCUMENT))
    monkeypatch.setenv("VGT_HARDRED_PERF_RUNS", "99")
    monkeypatch.setenv("VGT_HARDRED_PERF_WARMUP", "not-a-number")
    calls = _install_fake_netbench(monkeypatch, [_netbench_sample(10.0)])
    metrics = perf_runner.run_perf_domain(
        _PerfFakeVM(),
        SimpleNamespace(service_names=lambda: ["gedefense-control"]),
        _make_netbench_binary(tmp_path),
        hardening_index=0,
        lsm_active=[],
    )
    assert metrics.http_runs == perf_runner._HTTP_RUNS_MAX
    assert metrics.http_warmup_runs == perf_runner._HTTP_WARMUP_DEFAULT
    assert len(calls) == perf_runner._HTTP_RUNS_MAX + perf_runner._HTTP_WARMUP_DEFAULT


def test_perf_reports_not_tested_instead_of_inventing_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(perf_runner, "collect_host_environment", lambda: {"status": "NOT_TESTED", "error": "unavailable"})
    _install_fake_netbench(monkeypatch, [_netbench_sample(100.0)])
    vm = _PerfFakeVM(env_fail=True, io_ok=False)

    metrics = perf_runner.run_perf_domain(
        vm,
        SimpleNamespace(service_names=lambda: ["gedefense-control"]),
        tmp_path / "missing-netbench.exe",
        hardening_index=0,
        lsm_active=[],
        warmup_runs=1,
        measurement_runs=3,
    )

    assert metrics.http_bench_status == "NOT_TESTED"
    assert metrics.http_rps == 0.0
    assert metrics.http_runs_detail == []
    assert metrics.host_environment_status == "NOT_TESTED"
    assert metrics.vm_environment_status == "NOT_TESTED"
    assert metrics.cpu_governor == "NOT_TESTED"
    assert metrics.vm_load_1m is None
    assert metrics.vm_cpu_count is None
    assert metrics.perf_environment["http_bench"]["measurement_runs_used"] == 0
    assert metrics.perf_environment["vm"]["status"] == "NOT_TESTED"
    # IO microbench failure is tolerated and leaves zero values instead of fake data.
    assert metrics.sysbench_events_per_sec == 0.0
    assert metrics.fio_randwrite_iops == 0.0


def test_perf_tolerates_partial_measurement_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(perf_runner, "collect_host_environment", lambda: dict(_HOST_ENV_DOCUMENT))
    samples: list[object] = [
        subprocess.TimeoutExpired(cmd="netbench", timeout=90),  # warm-up fails
        _netbench_sample(100.0),
        subprocess.TimeoutExpired(cmd="netbench", timeout=90),  # one measured sub-run fails
        _netbench_sample(140.0),
    ]
    _install_fake_netbench(monkeypatch, samples)
    metrics = perf_runner.run_perf_domain(
        _PerfFakeVM(),
        SimpleNamespace(service_names=lambda: ["gedefense-control"]),
        _make_netbench_binary(tmp_path),
        hardening_index=0,
        lsm_active=[],
        warmup_runs=1,
        measurement_runs=3,
    )
    assert metrics.http_bench_status == "PARTIAL"
    assert metrics.http_rps == 120.0
    assert len(metrics.http_runs_detail) == 2
    assert metrics.perf_environment["http_bench"]["warmup_runs_completed"] == 0
    assert metrics.perf_environment["http_bench"]["run_errors"]

def test_waf_measurement_allowlists_and_restores_attacker_ip(settings_server, tmp_path: Path) -> None:
    server, state = settings_server
    original_allowlist = list(state.network["management_allowlist"])
    vm = _ScriptRunnerVM(server, tmp_path / "remote-work")
    vm.cfg.attacker_source_ip = "192.168.56.1"
    adapter = GeDefenseAdapter(vm)

    handle = adapter.begin_waf_measurement()
    assert handle["allowlist"]["ok"] is True
    assert "192.168.56.1/32" in state.network["management_allowlist"]

    restored = adapter.end_waf_measurement(handle)
    assert restored["ok"] is True
    assert state.network["management_allowlist"] == original_allowlist
    assert restored["restored"] is True
