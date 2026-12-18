"""Remote scripts for the GeDefense WAF measurement isolation."""

from __future__ import annotations

_REMOTE_TOKEN_SNIPPET = (
    'token = subprocess.check_output(\n'
    '    ["sudo", "cat", "/var/lib/vgt/gedefense-access/dashboard.token"], text=True\n'
    ').strip()'
)

_REMOTE_RATE_LIMIT_PY = r'''
import http.client, ipaddress, json, os, subprocess, sys, time, uuid

_PORT = int(os.environ.get("GD_API_PORT", "9844"))
_JOURNAL = __JOURNAL_PATH__
_PAYLOAD = json.loads(__PAYLOAD_JSON__)
_OP = __OP_JSON__
_ALLOWLIST_TARGET = _PAYLOAD.get("measurement_ip") or ""
_RATE_FIELDS = (
    "client_rate_per_minute",
    "client_rate_burst",
    "sensitive_rate_per_minute",
    "sensitive_rate_burst",
    "sensitive_global_rate_per_minute",
    "sensitive_global_rate_burst",
)
_PER_MINUTE_FIELDS = (
    "client_rate_per_minute",
    "sensitive_rate_per_minute",
    "sensitive_global_rate_per_minute",
)
_BURST_FIELDS = (
    "client_rate_burst",
    "sensitive_rate_burst",
    "sensitive_global_rate_burst",
)
_GUARD_FIELDS = ("enabled", "mode", "alert_score", "block_score", "enforce_rules", "rules")
_APPLY_ATTEMPTS = 3
_SETTLE_SECONDS = 0.35
_RATE_LIMIT_MIN = 1
_RATE_LIMIT_MAX = 1000000

token = subprocess.check_output(
    ["sudo", "cat", "/var/lib/vgt/gedefense-access/dashboard.token"], text=True
).strip()


def _http(method, path, body=None, timeout=5.0):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": "Bearer " + token,
        "X-VGT-Request-ID": str(uuid.uuid4()),
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection("127.0.0.1", _PORT, timeout=timeout)
    try:
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        return int(response.status), raw
    finally:
        connection.close()


def _read_settings():
    status, raw = _http("GET", "/api/v1/settings")
    if status != 200:
        raise RuntimeError("settings read failed: HTTP %d" % status)
    document = json.loads(raw.decode("utf-8", "replace"))
    if not isinstance(document, dict):
        raise RuntimeError("settings document is not a JSON object")
    revision = document.get("revision")
    l7 = document.get("l7")
    if isinstance(revision, bool) or not isinstance(revision, int):
        raise RuntimeError("settings document has no integer revision")
    if not isinstance(l7, dict):
        raise RuntimeError("settings document has no l7 namespace")
    for key in _RATE_FIELDS:
        value = l7.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            raise RuntimeError("l7 rate field %s is missing or not an integer" % key)
    return revision, l7


def _apply_l7(revision, settings):
    status, raw = _http("PUT", "/api/v1/settings/l7", {"expected_revision": revision, "settings": settings})
    text = raw.decode("utf-8", "replace")
    if status != 200:
        return status, None, "HTTP %d: %s" % (status, text[:160])
    try:
        view = json.loads(text)
    except ValueError:
        return status, None, "invalid JSON response"
    if not isinstance(view, dict):
        return status, None, "unexpected response document"
    return status, view, ""


def _rate_view(settings):
    return {key: settings.get(key) for key in _RATE_FIELDS}


def _measurement_allowlist_target():
    if not _ALLOWLIST_TARGET:
        return ""
    try:
        address = ipaddress.ip_address(str(_ALLOWLIST_TARGET).split("/", 1)[0])
    except ValueError:
        return ""
    return str(address) + ("/32" if address.version == 4 else "/128")


def _add_temporary_allowlist(target):
    status, raw = _http("POST", "/api/v1/allowlist/temporary", {
        "target": target,
        "ttl_seconds": 3600,
        "reason": "HardRed WAF measurement",
    })
    text = raw.decode("utf-8", "replace")
    if status not in (200, 201):
        return {"ok": False, "error": "HTTP %d: %s" % (status, text[:160])}
    try:
        document = json.loads(text)
    except ValueError:
        return {"ok": False, "error": "invalid JSON response"}
    if not isinstance(document, dict):
        return {"ok": False, "error": "unexpected response document"}
    return {
        "ok": True,
        "target": target,
        "temporary": bool(document.get("temporary", False)),
        "added": bool(document.get("added", False)),
        "present": bool(document.get("present", False)),
    }


def _restore_allowlist(journal):
    target = journal.get("allowlist_target")
    if not target:
        return {"ok": True, "noop": True}
    last_error = ""
    for attempt in range(_APPLY_ATTEMPTS):
        status, raw = _http("POST", "/api/v1/allowlist/temporary/remove", {
            "target": target,
            "reason": "HardRed WAF measurement complete",
        })
        text = raw.decode("utf-8", "replace")
        if status in (200, 404):
            return {"ok": True, "attempts": attempt + 1, "noop": False, "target": target}
        last_error = "HTTP %d: %s" % (status, text[:120])
        time.sleep(_SETTLE_SECONDS * (attempt + 1))
    return {"ok": False, "error": last_error or "temporary allowlist restore failed", "target": target}


def _guard_view(settings):
    return {key: settings.get(key) for key in _GUARD_FIELDS}


def _write_journal(payload):
    directory = os.path.dirname(_JOURNAL)
    if directory:
        os.makedirs(directory, exist_ok=True)
    temporary = _JOURNAL + ".tmp"
    descriptor = os.open(temporary, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, sort_keys=True)
    os.replace(temporary, _JOURNAL)


def _read_journal():
    try:
        with open(_JOURNAL, "r", encoding="utf-8") as stream:
            document = json.load(stream)
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("original_rate"), dict):
        return None
    return document


def _delete_journal():
    try:
        os.remove(_JOURNAL)
    except OSError:
        pass


def _restore_from_journal():
    journal = _read_journal()
    if journal is None:
        return {"restored": True, "noop": True, "reason": "no rate-limit isolation journal present"}
    allowlist_restore = _restore_allowlist(journal)
    if not allowlist_restore.get("ok"):
        return {"restored": False, "error": allowlist_restore.get("error") or "allowlist restore failed", "journal": _JOURNAL, "allowlist": allowlist_restore}
    original = journal.get("original_rate") or {}
    guard_before = journal.get("guard") or {}
    attempts = 0
    last_error = ""
    for attempt in range(_APPLY_ATTEMPTS):
        attempts = attempt + 1
        try:
            revision, current = _read_settings()
        except RuntimeError as exc:
            last_error = str(exc)[:160]
            time.sleep(_SETTLE_SECONDS * attempts)
            continue
        if all(current.get(key) == original.get(key) for key in _RATE_FIELDS):
            _delete_journal()
            return {"restored": True, "attempts": attempts, "guard_changed": _guard_view(current) != guard_before}
        restore = dict(current)
        for key in _RATE_FIELDS:
            value = original.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                restore[key] = value
        status, _view, error = _apply_l7(revision, restore)
        if status == 200:
            try:
                _revision, verified = _read_settings()
            except RuntimeError as exc:
                last_error = "restored rate limits could not be verified: %s" % str(exc)[:120]
                time.sleep(_SETTLE_SECONDS * attempts)
                continue
            if all(verified.get(key) == original.get(key) for key in _RATE_FIELDS):
                _delete_journal()
                return {
                    "restored": True,
                    "attempts": attempts,
                    "guard_changed": _guard_view(verified) != guard_before,
                }
            last_error = "restored rate limits did not verify against the original values"
        else:
            last_error = error or ("HTTP %d" % status)
        time.sleep(_SETTLE_SECONDS * attempts)
    return {"restored": False, "attempts": attempts, "error": last_error or "rate-limit restore failed", "journal": _JOURNAL}


def _op_begin():
    try:
        target_per_minute = int(_PAYLOAD.get("target_rate_per_minute", 1000000))
        target_burst = int(_PAYLOAD.get("target_burst", 100000))
    except (TypeError, ValueError):
        return {"ok": False, "operation": "begin", "stage": "args", "error": "invalid rate-limit target"}
    if target_per_minute < _RATE_LIMIT_MIN or target_per_minute > _RATE_LIMIT_MAX:
        return {"ok": False, "operation": "begin", "stage": "args", "error": "target_rate_per_minute outside schema bounds"}
    if target_burst < _RATE_LIMIT_MIN or target_burst > _RATE_LIMIT_MAX:
        return {"ok": False, "operation": "begin", "stage": "args", "error": "target_burst outside schema bounds"}

    recovered = None
    if _read_journal() is not None:
        # A previous measurement crashed before restoring: heal it before we
        # start a new one, so we never stack two original-value snapshots.
        recovered = _restore_from_journal()
        if not recovered.get("restored"):
            return {
                "ok": False,
                "operation": "begin",
                "stage": "recover_previous",
                "error": "a stale rate-limit isolation journal could not be restored",
                "recovery": recovered,
            }

    try:
        revision, current = _read_settings()
    except RuntimeError as exc:
        return {"ok": False, "operation": "begin", "stage": "read", "error": str(exc)[:160]}

    original_l7 = dict(current)
    original_rate = _rate_view(current)
    guard = _guard_view(current)
    allowlist_target = _measurement_allowlist_target()
    journal = {
        "schema": "vgt-hardred/gedefense-rate-limit-isolation/v1",
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "original_revision": revision,
        "original_rate": original_rate,
        "guard": guard,
        "allowlist_target": "",
    }

    def _raise_on(settings):
        raised = dict(settings)
        for key in _PER_MINUTE_FIELDS:
            raised[key] = max(int(original_rate[key]), target_per_minute)
        for key in _BURST_FIELDS:
            raised[key] = max(int(original_rate[key]), target_burst)
        return raised

    service = _raise_on(current)
    target_view = _rate_view(service)
    journal["target_rate"] = target_view
    _write_journal(journal)

    status = 0
    view = None
    error = ""
    for attempt in range(_APPLY_ATTEMPTS):
        status, view, error = _apply_l7(revision, service)
        if status == 200:
            break
        if status in (409, 429, 500, 502, 503, 504):
            if status != 409:
                time.sleep(_SETTLE_SECONDS * (attempt + 1))
            try:
                revision, current = _read_settings()
            except RuntimeError as exc:
                error = str(exc)[:160]
                break
            service = _raise_on(current)
            target_view = _rate_view(service)
            continue
        break

    if status != 200 or not isinstance(view, dict):
        restore = _restore_from_journal()
        return {
            "ok": False,
            "operation": "begin",
            "stage": "apply",
            "error": error or ("HTTP %d" % status),
            "restore": restore,
        }

    verified_rate = None
    verified_guard = None
    verified_revision = None
    for attempt in range(_APPLY_ATTEMPTS):
        try:
            verified_revision, verified = _read_settings()
            verified_rate = _rate_view(verified)
            verified_guard = _guard_view(verified)
            break
        except RuntimeError as exc:
            error = str(exc)[:160]
            time.sleep(_SETTLE_SECONDS * (attempt + 1))

    if verified_rate is None or verified_guard is None:
        restore = _restore_from_journal()
        return {
            "ok": False,
            "operation": "begin",
            "stage": "verify",
            "error": "applied rate limits could not be verified through the settings API: " + (error or "unknown"),
            "restore": restore,
        }

    guard_changed = sorted(key for key in _GUARD_FIELDS if verified_guard.get(key) != guard.get(key))
    rate_verified = all(verified_rate.get(key) == target_view.get(key) for key in _RATE_FIELDS)
    changed_keys = sorted(
        key for key in set(original_l7) | set(verified) if original_l7.get(key) != verified.get(key)
    )
    unexpected_changed = [key for key in changed_keys if key not in _RATE_FIELDS]
    if unexpected_changed or guard_changed or not rate_verified:
        restore = _restore_from_journal()
        return {
            "ok": False,
            "operation": "begin",
            "stage": "verify",
            "error": "measurement isolation violated its invariant (unexpected L7 settings drift or rate limits not live)",
            "unexpected_changed_keys": unexpected_changed,
            "unexpected_guard_changes": guard_changed,
            "rate_verified": rate_verified,
            "restore": restore,
        }

    allowlist_result = {"ok": True, "noop": True, "target": allowlist_target}
    if allowlist_target:
        added = _add_temporary_allowlist(allowlist_target)
        if not added.get("ok"):
            restore = _restore_from_journal()
            return {
                "ok": False,
                "operation": "begin",
                "stage": "allowlist_apply",
                "error": "could not add the measurement source IP to the temporary allowlist: " + str(added.get("error") or "unknown"),
                "restore": restore,
            }
        # Only a target the API reports as temporary belongs to this measurement;
        # an entry that was already an ordinary management allowlist entry is never
        # removed by the harness.
        if added.get("temporary"):
            journal["allowlist_target"] = allowlist_target
            _write_journal(journal)
        allowlist_result = added

    return {
        "ok": True,
        "operation": "begin",
        "active": True,
        "journal": _JOURNAL,
        "revision_before": journal["original_revision"],
        "revision_after": verified_revision,
        "original_rate": original_rate,
        "applied_rate": verified_rate,
        "changed_rate_keys": sorted(key for key in _RATE_FIELDS if verified_rate.get(key) != original_rate.get(key)),
        "changed_keys": changed_keys,
        "unexpected_changed_keys": [],
        "guard": guard,
        "guard_changed": [],
        "l7_enabled": bool(verified.get("enabled")),
        "l7_mode": str(verified.get("mode", "")),
        "allowlist": allowlist_result,
        "recovered_previous": recovered,
    }


def _op_end():
    journal = _read_journal()
    if journal is None:
        result = {"ok": True, "operation": "end", "restored": True, "noop": True, "reason": "no rate-limit isolation recorded"}
        try:
            revision, current = _read_settings()
            result["revision_after"] = revision
            result["current_rate"] = _rate_view(current)
            result["guard"] = _guard_view(current)
        except RuntimeError as exc:
            result["read_error"] = str(exc)[:160]
        return result

    restoration = _restore_from_journal()
    result = {"ok": bool(restoration.get("restored")), "operation": "end"}
    result.update(restoration)
    if not result["ok"]:
        result["error"] = restoration.get("error") or "rate-limit restore failed"
        result["journal"] = _JOURNAL
        return result
    try:
        revision, current = _read_settings()
        result["revision_after"] = revision
        result["current_rate"] = _rate_view(current)
        result["guard"] = _guard_view(current)
    except RuntimeError as exc:
        result["read_error"] = str(exc)[:160]
    return result


def _op_status():
    try:
        revision, current = _read_settings()
    except RuntimeError as exc:
        return {"ok": False, "operation": "status", "error": str(exc)[:160]}
    pending = _read_journal()
    return {
        "ok": True,
        "operation": "status",
        "revision": revision,
        "rate": _rate_view(current),
        "guard": _guard_view(current),
        "journal_present": pending is not None,
        "journal_original_rate": (pending or {}).get("original_rate"),
    }


def _run_operation():
    try:
        if _OP == "begin":
            return _op_begin()
        if _OP == "end":
            return _op_end()
        if _OP == "status":
            return _op_status()
        return {"ok": False, "operation": _OP, "error": "unsupported rate-limit isolation operation"}
    except Exception as exc:  # never leak a traceback (or credential material) into the transport
        return {"ok": False, "operation": _OP, "error": "internal error: %s" % str(exc)[:160]}


print(json.dumps(_run_operation(), sort_keys=True))
'''
