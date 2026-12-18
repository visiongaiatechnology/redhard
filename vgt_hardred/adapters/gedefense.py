"""GeDefense Linux 6.4.2 REST API & evidence telemetry adapter."""

from __future__ import annotations

import json
import posixpath
import time
from datetime import datetime, timezone
from typing import Any

from vgt_hardred.adapters.base import (
    AdapterCursor,
    TelemetryVerdict,
    compute_context_maturity,
    compute_event_ttfa_ms,
    effective_t0_epoch,
    parse_iso_utc,
)
from vgt_hardred.errors import BenchmarkError, ValidationError
from vgt_hardred.models import GroundTruthCase
from vgt_hardred.vm_control import VMController

from vgt_hardred.adapters.gedefense_waf_isolation import (
    WAF_RATE_LIMIT_MAX,
    WAF_RATE_LIMIT_MIN,
    WAF_RATE_LIMIT_TARGET_BURST,
    WAF_RATE_LIMIT_TARGET_PER_MINUTE,
    WafMeasurementIsolationError,
    _ISOLATION_BEGIN_TIMEOUT_SEC,
    _ISOLATION_END_TIMEOUT_SEC,
    _ISOLATION_STATUS_TIMEOUT_SEC,
    _RATE_LIMIT_JOURNAL_NAME,
    _REMOTE_RATE_LIMIT_PY,
    _REMOTE_TOKEN_SNIPPET,
    _build_remote_rate_limit_script,
    _validate_rate_limit_target,
)

from vgt_hardred.adapters.gedefense_snapshot import _REMOTE_SNAPSHOT_PY

def _section_ok(snap: dict[str, Any], key: str, expected_type: type) -> Any | None:
    val = snap.get(key)
    if isinstance(val, dict) and "_error" in val:
        return None
    if isinstance(val, expected_type):
        return val
    return None


def _is_housekeeping_event(kind: str, sev: str) -> bool:
    if kind in {
        "chronos.merkle_verified",
        "web_exposure.posture",
        "feeds.auto_synced",
        "feeds.kernel_reapplied",
        "transaction.runtime_drift",
        "kernel.mitigation_auxiliary_applied",
        "xdr.styx_flow_sensor_recovered",
        "xdr.styx_flow_sensor_degraded",
        "xdr.incident_log_rotated",
        "release.recovery",
        "release.qualified",
        "release.phase_changed",
        "fim.baseline_created",
        "deception.honeypot_armed",
        "titan_exec.policy_applied",
        "styx.policy_applied",
        "worker_guard.policy_applied",
    }:
        return True
    if sev == "info" and kind in {
        "xdr.sbc_correlated",
        "xdr.bpf_guard_tolerated",
        "xdr.persistence_read_open",
        "xdr.sec_crit_evidence",
    }:
        return True
    if kind.startswith((
        "feeds.",
        "chronos.",
        "release.",
        "web_exposure.",
        "kernel.mitigation_",
        "transaction.",
        "xdr.styx_flow_sensor_",
        "xdr.incident_log_",
        "selfcheck.",
        "hardening.",
    )):
        return True
    if sev == "info" and (
        "audit" in kind
        or kind.endswith((".policy_applied", ".policy_synced", ".capability_available", ".online", ".ready"))
    ):
        return True
    return False


_BACKGROUND_HOST_DAEMON_COMMS = (
    "comm=landscape-sysin ",
    "comm=systemd ",
    "comm=systemd-network ",
    "comm=systemd-journal ",
    "comm=systemd-udevd ",
    "comm=systemd-logind ",
    "comm=systemd-resolve ",
    "comm=monit ",
    "comm=cron ",
    "comm=snapd ",
    "comm=packagekitd ",
    "comm=unattended-upgr ",
    "comm=apt-check ",
)


def _is_background_host_noise(ev: dict[str, Any]) -> bool:
    """Filter autonomous VM OS daemon procfs probes unrelated to benchmark cases (symmetric for attack & benign)."""
    kind = str(ev.get("kind", ""))
    if kind != "xdr.memory_scrape_probe":
        return False
    msg = str(ev.get("message", ""))
    if any(tok in msg for tok in ("hardred-probe", "event-generator", "as-cred-mem", "/tmp/hardred-sandbox", "/dev/shm/hardred-sandbox")):
        return False
    if "kind=ptrace-access" not in msg:
        return False
    return any(comm in msg for comm in _BACKGROUND_HOST_DAEMON_COMMS)


class GeDefenseAdapter:
    contender_id = "gedefense"
    # Capability flag consumed by the WAF runner: this adapter can isolate the
    # measurement from the L7 rate limiter through the authenticated settings API.
    waf_rate_limit_isolation = True

    def __init__(self, vm: VMController) -> None:
        self.vm = vm
        self._waf_measurement_state: dict[str, Any] | None = None

    def service_names(self) -> list[str]:
        return ["gedefense-control", "gedefense-core", "gedefense-access"]

    def _verify_clean_attacker_allowlist(self) -> None:
        """Fail fast if attacker_source_ip is stuck in management_allowlist on a fresh snapshot."""
        cfg = getattr(self.vm, "cfg", None)
        attacker_ip = str(getattr(cfg, "attacker_source_ip", "") or "").strip()
        if not attacker_ip:
            return
        check_py = (
            "import ipaddress, json, subprocess, urllib.error, urllib.request, uuid\n"
            + _REMOTE_TOKEN_SNIPPET
            + f"attacker = ipaddress.ip_address({attacker_ip!r})\n"
            + "def api(method, path, body=None):\n"
            + "    data = json.dumps(body).encode() if body is not None else None\n"
            + "    hdr = {'Authorization': 'Bearer ' + token, 'X-VGT-Request-ID': str(uuid.uuid4())}\n"
            + "    if data is not None: hdr['Content-Type'] = 'application/json'\n"
            + "    req = urllib.request.Request('http://127.0.0.1:9844' + path, data=data, headers=hdr, method=method)\n"
            + "    with urllib.request.urlopen(req, timeout=8) as resp:\n"
            + "        return json.loads(resp.read().decode())\n"
            + "def has_attacker(allow):\n"
            + "    for entry in (allow or []):\n"
            + "        try:\n"
            + "            if attacker in ipaddress.ip_network(str(entry), strict=False):\n"
            + "                return str(entry)\n"
            + "        except ValueError:\n"
            + "            pass\n"
            + "    return ''\n"
            + "net = api('GET', '/api/v1/settings/network')\n"
            + "allow = ((net.get('settings') or {}).get('management_allowlist')) or []\n"
            + "hit = has_attacker(allow)\n"
            + "if hit:\n"
            + "    target = f'{attacker}/32' if attacker.version == 4 else f'{attacker}/128'\n"
            + "    try:\n"
            + "        api('POST', '/api/v1/allowlist/temporary/remove', {'target': target, 'reason': 'HardRed preflight cleanup'})\n"
            + "    except Exception:\n"
            + "        pass\n"
            + "    net = api('GET', '/api/v1/settings/network')\n"
            + "    allow = ((net.get('settings') or {}).get('management_allowlist')) or []\n"
            + "    hit = has_attacker(allow)\n"
            + "print(json.dumps({'allowlist': allow, 'contaminated': hit}))\n"
        )
        rc, out, _ = self.vm.ssh("python3 -", timeout_sec=15, stdin_text=check_py)
        if rc != 0 or not (out or "").strip():
            return
        try:
            info = json.loads(out.strip().splitlines()[-1])
        except ValueError:
            return
        hit = str(info.get("contaminated") or "")
        if hit:
            raise BenchmarkError(
                f"Snapshot contamination: attacker_source_ip {attacker_ip} matches permanent "
                f"management_allowlist entry {hit!r} on clean boot (breaks hardred-netids). "
                "Remove it from the target VM and re-take an offline snapshot first."
            )

    def prepare(self) -> None:
        self.vm.ensure_sandboxes()
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            snap = self._fetch_snapshot()
            st = snap.get("status")
            if isinstance(st, dict) and st.get("core_connected") is True:
                self._verify_clean_attacker_allowlist()
                self.clear_attacker_blocks()
                self.vm.measure_clock_offset(force_refresh=True)
                return
            time.sleep(2.0)

    def clear_attacker_blocks(self) -> None:
        unban_py = r'''
import json, subprocess, uuid, urllib.request
token = subprocess.check_output(["sudo", "cat", "/var/lib/vgt/gedefense-access/dashboard.token"], text=True).strip()
def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    hdr = {"Authorization": f"Bearer {token}", "X-VGT-Request-ID": str(uuid.uuid4())}
    if data: hdr["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:9844{path}", data=data, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r: return json.loads(r.read().decode())
    except Exception: return {}
st = api("GET", "/api/v1/status")
for b in (st.get("blocks") or []):
    bid, tgt = b.get("id"), b.get("target")
    if bid and tgt:
        api("DELETE", f"/api/v1/blocks/{bid}", {"confirmation": f"REMOVE BLOCK {tgt}", "reason": "Benchmark between-case IP unban"})
'''
        self.vm.ssh("python3 -", timeout_sec=15, stdin_text=unban_py)

    # -- AP4: WAF rate-limit isolation -------------------------------------

    def _rate_limit_journal_path(self) -> str:
        return posixpath.join(str(self.vm.cfg.remote_work_dir), _RATE_LIMIT_JOURNAL_NAME)

    def _run_remote_rate_limit_op(self, op: str, payload: dict[str, Any], timeout_sec: int) -> dict[str, Any]:
        """Execute one bounded authenticated settings operation on the VM and return its JSON result."""
        script = _build_remote_rate_limit_script(op, payload, self._rate_limit_journal_path())
        try:
            rc, out, err = self.vm.ssh("python3 -", timeout_sec=timeout_sec, stdin_text=script)
        except Exception as exc:  # TransportError and any bounded transport failure: fail closed
            raise WafMeasurementIsolationError(
                f"rate-limit isolation {op} failed at the transport level: {exc}"
            ) from exc
        if rc != 0:
            detail = (err or "").strip()[:200]
            raise WafMeasurementIsolationError(f"rate-limit isolation {op} failed on the VM (rc={rc}): {detail}")
        lines = [line for line in (out or "").splitlines() if line.strip()]
        if not lines:
            raise WafMeasurementIsolationError(f"rate-limit isolation {op} returned no result")
        try:
            result = json.loads(lines[-1])
        except ValueError as exc:
            raise WafMeasurementIsolationError(f"rate-limit isolation {op} returned unparseable output") from exc
        if not isinstance(result, dict):
            raise WafMeasurementIsolationError(f"rate-limit isolation {op} returned a non-object result")
        return result

    def begin_waf_measurement(
        self,
        *,
        target_rate_per_minute: int = WAF_RATE_LIMIT_TARGET_PER_MINUTE,
        target_burst: int = WAF_RATE_LIMIT_TARGET_BURST,
        measurement_ip: str | None = None,
        timeout_sec: int = _ISOLATION_BEGIN_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """Raise only the six hot-class L7 rate limits and snapshot the original values.

        The optional measurement source IP is added to the management allowlist
        for the duration of the measurement (and removed by ``end_waf_measurement``)
        so the XDP/Kinetic ban cannot abort the GoTestWAF run. The WAF rules,
        block score, mode and release gates are never changed.
        """
        per_minute = _validate_rate_limit_target("target_rate_per_minute", target_rate_per_minute)
        burst = _validate_rate_limit_target("target_burst", target_burst)
        if measurement_ip is None:
            cfg = getattr(self.vm, "cfg", None)
            measurement_ip = str(getattr(cfg, "attacker_source_ip", "") or "")
        if self._waf_measurement_state is not None:
            return {**self._waf_measurement_state, "reused": True}
        result = self._run_remote_rate_limit_op(
            "begin",
            {"target_rate_per_minute": per_minute, "target_burst": burst, "measurement_ip": measurement_ip},
            timeout_sec=max(1, int(timeout_sec)),
        )
        if not result.get("ok"):
            restore = result.get("restore") if isinstance(result.get("restore"), dict) else {}
            restore_note = ""
            if restore and restore.get("restored") is False:
                restore_note = " rate limits could NOT be restored; journal kept for recovery."
            stage = str(result.get("stage") or "unknown")
            message = str(result.get("error") or "rate-limit isolation rejected")
            raise WafMeasurementIsolationError(
                f"WAF rate-limit isolation could not be established (stage={stage}): {message}.{restore_note}"
            )
        if not result.get("active", False):
            raise WafMeasurementIsolationError("WAF rate-limit isolation reported no active state")
        if measurement_ip:
            # The netids stage may already have installed an XDP/Kinetic ban for
            # the measurement source. The allowlist prevents new bans; clear any
            # ban that predates the measurement as a best effort, never failing the
            # isolation if this optional cleanup is unavailable.
            try:
                self.clear_attacker_blocks()
            except Exception:
                pass
        state = {
            "active": True,
            "supported": True,
            "operation": "begin",
            "original_rate": result.get("original_rate") or {},
            "applied_rate": result.get("applied_rate") or {},
            "changed_rate_keys": result.get("changed_rate_keys") or [],
            "changed_keys": result.get("changed_keys") or [],
            "unexpected_changed_keys": result.get("unexpected_changed_keys") or [],
            "guard": result.get("guard") or {},
            "revision_before": result.get("revision_before"),
            "revision_after": result.get("revision_after"),
            "l7_enabled": bool(result.get("l7_enabled", False)),
            "l7_mode": str(result.get("l7_mode") or ""),
            "allowlist": result.get("allowlist") or {"ok": True, "noop": True},
            "recovered_previous": result.get("recovered_previous"),
            "journal": str(result.get("journal") or self._rate_limit_journal_path()),
        }
        self._waf_measurement_state = state
        return dict(state)

    def end_waf_measurement(
        self,
        state: dict[str, Any] | None = None,
        *,
        timeout_sec: int = _ISOLATION_END_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """Restore the original L7 rate limits (idempotent) and drop the isolation journal.

        A stale journal from a crashed earlier measurement is healed as well. Raises
        WafMeasurementIsolationError when the restore cannot be verified; the journal is
        kept on the VM so a later run (or an operator) can finish the restore.
        """
        del state  # the authoritative snapshot lives in the VM journal, not in host memory
        result = self._run_remote_rate_limit_op("end", {}, timeout_sec=max(1, int(timeout_sec)))
        if not result.get("ok") or not result.get("restored", False):
            detail = str(result.get("error") or "rate-limit restore was not verified")[:300]
            raise WafMeasurementIsolationError(
                f"WAF rate-limit isolation restore failed: {detail}. "
                f"Recovery journal: {self._rate_limit_journal_path()}"
            )
        self._waf_measurement_state = None
        return result

    def waf_measurement_active(self) -> bool:
        return self._waf_measurement_state is not None

    def waf_measurement_status(self, *, timeout_sec: int = _ISOLATION_STATUS_TIMEOUT_SEC) -> dict[str, Any]:
        """Read-only diagnostic: current L7 rate values, revision and pending journal state."""
        return self._run_remote_rate_limit_op("status", {}, timeout_sec=max(1, int(timeout_sec)))

    def _fetch_snapshot(self) -> dict[str, Any]:
        rc, out, err = self.vm.ssh("python3 -", timeout_sec=20, stdin_text=_REMOTE_SNAPSHOT_PY)
        if rc != 0:
            return {"_ssh_error": err.strip() or f"rc={rc}"}
        try:
            return json.loads(out.strip().splitlines()[-1])
        except Exception as exc:
            return {"_parse_error": str(exc)}

    def capture_cursor(self) -> AdapterCursor:
        vm_off = self.vm.clock_offset()
        snap = self._fetch_snapshot()
        return AdapterCursor(
            captured_utc=datetime.now(timezone.utc).isoformat(),
            state=snap,
            vm_clock_offset=vm_off,
        )

    def collect_since(
        self,
        cursor: AdapterCursor,
        case: GroundTruthCase,
        started_utc: str,
        settle_sec: float = 1.5,
    ) -> TelemetryVerdict:
        if settle_sec > 0:
            time.sleep(settle_sec)
        after = self._fetch_snapshot()
        return diff_snapshots(
            cursor.state,
            after,
            started_utc,
            vm_clock_offset=cursor.vm_clock_offset,
            t0_epoch_override=cursor.vm_t0_epoch,
        )


def _valid_pair(before: dict[str, Any], after: dict[str, Any], key: str, expected_type: type) -> tuple[Any, Any] | None:
    b_val = _section_ok(before, key, expected_type)
    a_val = _section_ok(after, key, expected_type)
    if b_val is None or a_val is None:
        return None
    return b_val, a_val


def diff_snapshots(
    before: dict[str, Any],
    after: dict[str, Any],
    started_utc: str,
    vm_clock_offset: float = 0.0,
    t0_epoch_override: float | None = None,
) -> TelemetryVerdict:
    t0_epoch = effective_t0_epoch(
        started_utc,
        vm_clock_offset=vm_clock_offset,
        t0_epoch_override=t0_epoch_override,
    )
    t0_floor = t0_epoch - 0.020

    alerts: list[dict[str, Any]] = []
    ttfa_candidates: list[float] = []
    has_story_or_lineage = False

    # 1. Status events (strict ID isolation; skip failed snapshots and pure housekeeping)
    pair = _valid_pair(before, after, "status", dict)
    if pair is not None:
        b_st, a_st = pair
        b_ev_ids = {e.get("id") for e in (b_st.get("events") or []) if isinstance(e, dict) and e.get("id")}
        for ev in (a_st.get("events") or []):
            if not isinstance(ev, dict):
                continue
            eid = ev.get("id")
            ev_ts = parse_iso_utc(ev.get("time"))
            is_new = (eid is not None and eid not in b_ev_ids) or (eid is None and ev_ts is not None and ev_ts >= t0_floor)
            if not is_new:
                continue
            sev = str(ev.get("severity", "")).lower()
            kind = str(ev.get("kind", ""))
            if _is_housekeeping_event(kind, sev) or _is_background_host_noise(ev):
                continue
            alerts.append({"sensor": ev.get("source", "status"), "kind": kind, "message": ev.get("message", ""), "target": ev.get("target", ""), "severity": sev})
            ttfa_val = compute_event_ttfa_ms(ev_ts, t0_epoch, jitter_grace_sec=0.020)
            if ttfa_val is not None:
                ttfa_candidates.append(ttfa_val)

    # 2. L7 WAF findings & counters
    pair = _valid_pair(before, after, "l7", dict)
    if pair is not None:
        b_l7, a_l7 = pair
        b_l7_st = b_l7.get("status") or {}
        a_l7_st = a_l7.get("status") or {}
        b_l7_findings = {f.get("id") or json.dumps(f, sort_keys=True) for f in (b_l7.get("findings") or []) if isinstance(f, dict)}
        for f in (a_l7.get("findings") or []):
            if not isinstance(f, dict):
                continue
            fk = f.get("id") or json.dumps(f, sort_keys=True)
            if fk not in b_l7_findings:
                alerts.append({"sensor": "l7-waf", "uri": f.get("uri", f.get("path", "")), "rule_id": f.get("rule_id", f.get("rule", "L7")), "src_ip": f.get("remote_addr", ""), **f})
                ts = parse_iso_utc(f.get("time") or f.get("observed_utc"))
                ttfa_val = compute_event_ttfa_ms(ts, t0_epoch, jitter_grace_sec=0.020)
                if ttfa_val is not None:
                    ttfa_candidates.append(ttfa_val)

        l7_delta = (
            int(a_l7_st.get("findings_total", 0)) - int(b_l7_st.get("findings_total", 0))
            + int(a_l7_st.get("blocked_total", 0)) - int(b_l7_st.get("blocked_total", 0))
            + int(a_l7_st.get("inline_blocked_total", 0)) - int(b_l7_st.get("inline_blocked_total", 0))
            + int(a_l7_st.get("rate_limited_total", 0)) - int(b_l7_st.get("rate_limited_total", 0))
        )
        if l7_delta > 0 and not any(a.get("sensor") == "l7-waf" for a in alerts):
            alerts.append({"sensor": "l7-waf", "rule_id": "L7.INLINE", "delta": l7_delta})

    # 3. Kinetic / XDP drops & bans
    pair_kl = _valid_pair(before, after, "kinetic_live", dict)
    if pair_kl is not None:
        b_k_st = (pair_kl[0].get("status") or {})
        a_k_st = (pair_kl[1].get("status") or {})
        for key in ("bans_enforced_total", "portscans_total", "velocity_bursts_total", "l7_strikes_total"):
            d = int(a_k_st.get(key, 0)) - int(b_k_st.get(key, 0))
            if d > 0:
                alerts.append({"sensor": "kinetic-xdp", "rule_id": f"KINETIC.{key}", "delta": d})
    pair_ke = _valid_pair(before, after, "kinetic_events", dict)
    if pair_ke is not None:
        k_drops_delta = int(pair_ke[1].get("drops", 0)) - int(pair_ke[0].get("drops", 0))
        if k_drops_delta > 0:
            alerts.append({"sensor": "kinetic-xdp", "rule_id": "KINETIC.XDP_DROP", "delta": k_drops_delta})

    # 4. TITAN-Exec denied/blocked exec events (action != 1 or DENY/BLOCK/UNTRUSTED/CONTAIN rule)
    pair_te = _valid_pair(before, after, "titan_exec_events", dict)
    if pair_te is not None:
        b_te = pair_te[0].get("events") or []
        a_te = pair_te[1].get("events") or []
        b_te_sigs = {(e.get("ts_ns"), e.get("pid"), e.get("comm")) for e in b_te if isinstance(e, dict)}
        for ev in a_te:
            if not isinstance(ev, dict):
                continue
            sig = (ev.get("ts_ns"), ev.get("pid"), ev.get("comm"))
            if sig in b_te_sigs:
                continue
            rule_id = str(ev.get("rule_id", ""))
            action = int(ev.get("action", 1))
            if action != 1 or ("DENY" in rule_id or "BLOCK" in rule_id or "UNTRUSTED" in rule_id or "CONTAIN" in rule_id):
                alerts.append({"sensor": "titan-exec", "pid": ev.get("pid"), "process": ev.get("comm"), "rule_id": rule_id, "action": action, "lineage": True})
                has_story_or_lineage = True

    # 5. Worker Guard denials
    pair_wg = _valid_pair(before, after, "worker_guard", dict)
    if pair_wg is not None:
        b_wg = pair_wg[0].get("counters") or {}
        a_wg = pair_wg[1].get("counters") or {}
        wg_delta = (
            (int(a_wg.get("denied_exec", 0)) - int(b_wg.get("denied_exec", 0)))
            + (int(a_wg.get("denied_mmap", 0)) - int(b_wg.get("denied_mmap", 0)))
            + (int(a_wg.get("events", 0)) - int(b_wg.get("events", 0)))
        )
        if wg_delta > 0:
            alerts.append({"sensor": "worker-guard", "rule_id": "WORKER_GUARD", "delta": wg_delta, "lineage": True})
            has_story_or_lineage = True

    # 6. StyX policy drops
    pair_styx = _valid_pair(before, after, "styx", dict)
    if pair_styx is not None:
        b_styx = pair_styx[0].get("kernel_health") or {}
        a_styx = pair_styx[1].get("kernel_health") or {}
        styx_drops = int(a_styx.get("PolicyDrops", 0)) - int(b_styx.get("PolicyDrops", 0))
        if styx_drops > 0:
            alerts.append({"sensor": "styx-egress", "rule_id": "STYX.POLICY_DROP", "delta": styx_drops, "lineage": True})
            has_story_or_lineage = True

    # 7. XDR attack stories / incidents / responses delta
    pair_stories = _valid_pair(before, after, "attack_stories", list)
    if pair_stories is not None:
        b_story_map = {
            st.get("chain_id"): len(st.get("nodes") or [])
            for st in pair_stories[0]
            if isinstance(st, dict) and st.get("chain_id")
        }
        for st in pair_stories[1]:
            if not isinstance(st, dict):
                continue
            cid = st.get("chain_id")
            n_nodes = len(st.get("nodes") or [])
            if cid and (cid not in b_story_map or n_nodes > b_story_map[cid]):
                alerts.append({"sensor": "xdr-dag", "chain_id": cid, "attack_story": True, "nodes": n_nodes})
                has_story_or_lineage = True

    pair_fx = _valid_pair(before, after, "forensics", dict)
    if pair_fx is not None:
        b_xdr = pair_fx[0].get("xdr") or {}
        a_xdr = pair_fx[1].get("xdr") or {}
        inc_delta = int(a_xdr.get("incidents_total", 0)) - int(b_xdr.get("incidents_total", 0))
        act_delta = int(a_xdr.get("actions_total", 0)) - int(b_xdr.get("actions_total", 0))
        if inc_delta > 0 or act_delta > 0:
            alerts.append({"sensor": "xdr", "rule_id": "XDR.INCIDENT", "incidents_delta": inc_delta, "actions_delta": act_delta, "lineage": True})
            has_story_or_lineage = True

    pair_resp = _valid_pair(before, after, "responses", list)
    if pair_resp is not None and len(pair_resp[1]) > len(pair_resp[0]):
        b_resp_ids = {r.get("id") or json.dumps(r, sort_keys=True) for r in pair_resp[0] if isinstance(r, dict)}
        new_resp = [
            r for r in pair_resp[1]
            if isinstance(r, dict) and (r.get("id") or json.dumps(r, sort_keys=True)) not in b_resp_ids
        ]
        if new_resp:
            alerts.append({"sensor": "response-broker", "rule_id": "ACTIVE_RESPONSE", "delta": len(new_resp)})

    # 8. TLS sensor storm / findings
    pair_tls = _valid_pair(before, after, "tls_sensor", dict)
    if pair_tls is not None:
        b_tls = pair_tls[0].get("tls_engine") or {}
        a_tls = pair_tls[1].get("tls_engine") or {}
        if int(a_tls.get("findings", 0)) > int(b_tls.get("findings", 0)):
            alerts.append({"sensor": "tls-sensor", "rule_id": "TLS.ENGINE", "delta": int(a_tls.get("findings", 0)) - int(b_tls.get("findings", 0))})

    detected = len(alerts) > 0
    ctx = compute_context_maturity(alerts, has_lineage_or_chain=has_story_or_lineage)
    ttfa = round(min(ttfa_candidates), 2) if ttfa_candidates else (250.0 if detected else None)
    summary = ", ".join(str(a.get("rule_id") or a.get("kind") or a.get("sensor")) for a in alerts[:5]) or "none"
    return TelemetryVerdict(
        detected=detected,
        context_maturity=ctx,
        ttfa_ms=ttfa,
        evidence_summary=summary,
        raw_alerts=alerts[:15],
    )
