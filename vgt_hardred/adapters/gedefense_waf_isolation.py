"""AP4: bounded L7 rate-limit isolation for the GeDefense WAF measurement.

The remote script talks only to the loopback dashboard API, reads the dashboard
token itself and never prints it. Only the six hot-class L7 rate limits are
raised; the script snapshots enabled/mode/alert_score/block_score/enforce_rules/
rules and restores/aborts if any guard field would change.
"""

from __future__ import annotations

import json
from typing import Any

from vgt_hardred.errors import BenchmarkError, ValidationError

# ---------------------------------------------------------------------------
# AP4: WAF measurement isolation (L7 rate limits only, authenticated Fabric API)
# ---------------------------------------------------------------------------
#
# The GoTestWAF true-negative phase used to be polluted by HTTP 429 responses
# from the GeDefense L7 token-bucket limiter. For a WAF-only measurement the six
# hot-class L7 rate limits are raised temporarily through the authenticated
# Fabric settings API (PUT /api/v1/settings/l7), and restored to their exact
# original values in a finally path. No WAF detector, rule, block score, mode or
# release gate is ever touched: the remote script snapshots those fields and
# aborts + restores when any of them would change.
WAF_RATE_LIMIT_TARGET_PER_MINUTE = 1_000_000
WAF_RATE_LIMIT_TARGET_BURST = 100_000
# Schema bounds of the six hot-class L7 limiter fields (min 1, max 1_000_000).
WAF_RATE_LIMIT_MIN = 1
WAF_RATE_LIMIT_MAX = 1_000_000

_WAF_RATE_FIELDS: tuple[str, ...] = (
    "client_rate_per_minute",
    "client_rate_burst",
    "sensitive_rate_per_minute",
    "sensitive_rate_burst",
    "sensitive_global_rate_per_minute",
    "sensitive_global_rate_burst",
)
_WAF_GUARD_FIELDS: tuple[str, ...] = ("enabled", "mode", "alert_score", "block_score", "enforce_rules", "rules")
_RATE_LIMIT_JOURNAL_NAME = "waf_rate_limit_isolation.json"
_ISOLATION_BEGIN_TIMEOUT_SEC = 45
_ISOLATION_END_TIMEOUT_SEC = 45
_ISOLATION_STATUS_TIMEOUT_SEC = 20


class WafMeasurementIsolationError(BenchmarkError):
    """Raised when the L7 rate-limit isolation for a WAF measurement cannot be applied or restored."""


# The remote script runs on the benchmark VM via `python3 -` over SSH. It talks
# only to the loopback dashboard API, reads the dashboard token itself and never
# prints it. `__OP_JSON__`, `__PAYLOAD_JSON__` and `__JOURNAL_PATH__` are replaced
# host-side with Python/JSON string literals before transmission.
from vgt_hardred.adapters.gedefense_waf_remote import (
    _REMOTE_RATE_LIMIT_PY,
    _REMOTE_TOKEN_SNIPPET,
)



def _validate_rate_limit_target(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer")
    if not (WAF_RATE_LIMIT_MIN <= value <= WAF_RATE_LIMIT_MAX):
        raise ValidationError(
            f"{name}={value} is outside the GeDefense L7 schema bounds "
            f"[{WAF_RATE_LIMIT_MIN}, {WAF_RATE_LIMIT_MAX}]"
        )
    return value


def _build_remote_rate_limit_script(op: str, payload: dict[str, Any], journal_path: str) -> str:
    script = _REMOTE_RATE_LIMIT_PY
    replacements = {
        "__OP_JSON__": json.dumps(op),
        "__PAYLOAD_JSON__": json.dumps(json.dumps(payload, sort_keys=True)),
        "__JOURNAL_PATH__": json.dumps(journal_path),
    }
    for placeholder, value in replacements.items():
        if placeholder not in script:
            raise WafMeasurementIsolationError(f"remote rate-limit template is missing {placeholder}")
        script = script.replace(placeholder, value)
    return script

