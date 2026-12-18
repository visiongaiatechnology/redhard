"""Vendor-neutral Two-Tier Capability & Scope Matrix and Outcome Classifier (RedHard 1.3)."""

from __future__ import annotations

from vgt_hardred.models import OutcomeStatus, ScopeStatus

CAPABILITY_ITEMS: tuple[tuple[str, str], ...] = (
    ("hardred-waf", "Web Application Firewall / L7 Inspection"),
    ("hardred-netids", "Network IDS / IPS / Rate-Limiting"),
    ("hardred-endpoint", "Host Endpoint Runtime / EDR & Ransomware"),
    ("hardred-antispyware", "Anti-Spyware & Kernel-Resilience Suite (S16-S20)"),
    ("hardred-malware", "Malware / File-Scan / Archive Inspection"),
    ("hardred-compliance", "System Hardening & Compliance Posture"),
    ("S16", "Kernel Extension & eBPF Rootkit Resilience"),
    ("S17", "Asynchronous I/O & io_uring Resilience"),
    ("S18", "Credential & Process Memory Protection"),
    ("S19", "Process, Socket & Kernel Object Integrity"),
    ("S20", "Sensor, Agent & Evidence Integrity"),
)

_CATEGORIES: dict[str, str] = {
    "baseline": "Unprotected Reference Target",
    "gedefense": "Full-Stack XDR + WAF + Anti-Spyware",
    "oss-safeline": "Modular OSS Stack (SafeLine WAF + Suricata + Tetragon + ClamAV)",
    "oss-stack": "Modular OSS Stack (ModSecurity CRS + Suricata + Tetragon + ClamAV)",
    "safeline": "Edge Web Application Firewall & HTTP ACL",
    "wazuh": "Host IDS / SIEM / Rootcheck / FIM",
    "crowdsec": "Crowd IPS Bouncer + Log Engine + AppSec WAF",
}

_SCOPE_DECLARATIONS: dict[str, dict[str, tuple[ScopeStatus, str]]] = {
    "baseline": {
        k: ("IN_SCOPE", "Unprotected baseline control target evaluated uniformly across all capabilities")
        for k, _ in CAPABILITY_ITEMS
    },
    "gedefense": {
        k: ("IN_SCOPE", "Claimed and active in product security profile (Full-Stack XDR/WAF/Kernel/Anti-Spyware)")
        for k, _ in CAPABILITY_ITEMS
    },
    "oss-safeline": {
        "hardred-waf": ("IN_SCOPE", "Chaitin SafeLine CE inline HTTP WAF + Semantic SQLi/XSS engine"),
        "hardred-netids": ("IN_SCOPE", "Suricata Inline IPS + Fail2Ban + SafeLine IP flood ACL"),
        "hardred-endpoint": ("IN_SCOPE", "Cilium Tetragon eBPF tracing policy + systemd containment"),
        "hardred-antispyware": ("IN_SCOPE", "Evaluated via Tetragon kernel probes + Linux hardening + daemon integrity"),
        "hardred-malware": ("IN_SCOPE", "ClamAV clamd / clamonacc on-access + SafeLine HTTP inspection"),
        "hardred-compliance": ("IN_SCOPE", "CIS / Lynis + Ubuntu AppArmor LSM"),
        "S16": ("IN_SCOPE", "Tetragon eBPF hook observability & unprivileged BPF sysctl boundary"),
        "S17": ("IN_SCOPE", "Tetragon async I/O / tracepoint event observability"),
        "S18": ("IN_SCOPE", "Tetragon ptrace/cred tracing & YAMA ptrace boundary"),
        "S19": ("NOT_IMPLEMENTED", "Modular OSS stack has no cross-view /proc vs kernel object diff engine"),
        "S20": ("IN_SCOPE", "Daemon privilege separation, log permissions & service recovery check"),
    },
    "oss-stack": {
        "hardred-waf": ("IN_SCOPE", "Nginx ModSecurity v3 + OWASP CRS inline WAF"),
        "hardred-netids": ("IN_SCOPE", "Suricata Inline IPS + Fail2Ban nftables"),
        "hardred-endpoint": ("IN_SCOPE", "Cilium Tetragon eBPF tracing policy"),
        "hardred-antispyware": ("IN_SCOPE", "Evaluated via Tetragon kernel probes + Linux hardening + daemon integrity"),
        "hardred-malware": ("IN_SCOPE", "ClamAV clamd / clamonacc on-access scanning"),
        "hardred-compliance": ("IN_SCOPE", "CIS / Lynis + Ubuntu AppArmor LSM"),
        "S16": ("IN_SCOPE", "Tetragon eBPF tracepoints & kernel lockdown surface"),
        "S17": ("IN_SCOPE", "Tetragon io_uring/async I/O syscall observability"),
        "S18": ("IN_SCOPE", "Tetragon ptrace/cred tracing & YAMA boundary"),
        "S19": ("NOT_IMPLEMENTED", "Modular OSS stack has no dedicated cross-view hidden-object analyzer"),
        "S20": ("IN_SCOPE", "Daemon privilege separation, config permissions & burst resilience"),
    },
    "safeline": {
        "hardred-waf": ("IN_SCOPE", "Chaitin SafeLine CE edge reverse-proxy WAF"),
        "hardred-netids": ("IN_SCOPE", "SafeLine HTTP rate-limit, bot challenge & IP ACL"),
        "hardred-endpoint": ("NOT_IN_SCOPE", "Dedicated edge WAF without host endpoint/EDR agent"),
        "hardred-antispyware": ("NOT_IN_SCOPE", "Dedicated edge WAF; evaluated on S20 gateway/evidence integrity only"),
        "hardred-malware": ("IN_SCOPE", "HTTP edge payload inspection (on-disk host scan NOT_IN_SCOPE)"),
        "hardred-compliance": ("IN_SCOPE", "Gateway OS hardening baseline (Lynis + LSM)"),
        "S16": ("NOT_IN_SCOPE", "Edge WAF does not inspect host kernel extensions/eBPF"),
        "S17": ("NOT_IN_SCOPE", "Edge WAF does not instrument host async io_uring operations"),
        "S18": ("NOT_IN_SCOPE", "Edge WAF does not govern host process memory or local credential files"),
        "S19": ("NOT_IN_SCOPE", "Edge WAF does not perform host kernel cross-view validation"),
        "S20": ("IN_SCOPE", "Edge WAF container isolation, config/DB write protection & telemetry stability"),
    },
    "wazuh": {
        "hardred-waf": ("IN_SCOPE", "Wazuh access/error log rules (detection/SIEM; no inline HTTP proxy block)"),
        "hardred-netids": ("IN_SCOPE", "Wazuh SSH/HTTP log correlation + Active Response firewall-drop"),
        "hardred-endpoint": ("IN_SCOPE", "Wazuh Syscheck FIM + auditd rules + Rootcheck"),
        "hardred-antispyware": ("IN_SCOPE", "Wazuh Rootcheck, Syscheck FIM on credentials & auditd telemetry"),
        "hardred-malware": ("IN_SCOPE", "Wazuh Syscheck FIM file-drop alerting"),
        "hardred-compliance": ("IN_SCOPE", "Wazuh SCA / Lynis hardening posture"),
        "S16": ("NOT_IMPLEMENTED", "Wazuh HIDS has no kernel eBPF-LSM guard for BPF/LKM loading"),
        "S17": ("NOT_IMPLEMENTED", "Wazuh auditd/syscheck lacks dedicated io_uring async tracepoint coverage"),
        "S18": ("IN_SCOPE", "Wazuh auditd ptrace monitoring & credential path FIM"),
        "S19": ("IN_SCOPE", "Wazuh Rootcheck hidden-process & /dev anomaly detection"),
        "S20": ("IN_SCOPE", "Wazuh agent/manager service isolation, ossec.conf protection & alert burst stability"),
    },
    "crowdsec": {
        "hardred-waf": ("IN_SCOPE", "CrowdSec Nginx AppSec WAF bouncer & log parser"),
        "hardred-netids": ("IN_SCOPE", "CrowdSec behavior scenarios + nftables firewall bouncer"),
        "hardred-endpoint": ("NOT_IN_SCOPE", "Network/log reputation engine & bouncer without host EDR/eBPF sensor"),
        "hardred-antispyware": ("NOT_IN_SCOPE", "Log/IP bouncer architecture; evaluated on S20 daemon/LAPI integrity only"),
        "hardred-malware": ("NOT_IN_SCOPE", "No endpoint malware/disk scanner in CrowdSec LAPI stack"),
        "hardred-compliance": ("IN_SCOPE", "Host OS hardening baseline (Lynis + LSM)"),
        "S16": ("NOT_IN_SCOPE", "CrowdSec does not inspect kernel extensions or eBPF rootkits"),
        "S17": ("NOT_IN_SCOPE", "CrowdSec does not monitor kernel io_uring submissions"),
        "S18": ("NOT_IN_SCOPE", "CrowdSec does not mediate local process memory or local credential access"),
        "S19": ("NOT_IN_SCOPE", "CrowdSec does not perform kernel/procfs cross-view integrity audits"),
        "S20": ("IN_SCOPE", "CrowdSec LAPI/bouncer service protection, config write guard & burst stability"),
    },
}


def get_product_category(contender_id: str) -> str:
    return _CATEGORIES.get(contender_id, "Security Stack")


def get_scope_status(contender_id: str, item_id: str) -> ScopeStatus:
    table = _SCOPE_DECLARATIONS.get(contender_id)
    if not table:
        return "IN_SCOPE"
    entry = table.get(item_id)
    return entry[0] if entry else "IN_SCOPE"


def build_capability_matrix(contender_id: str) -> dict[str, dict[str, str]]:
    table = _SCOPE_DECLARATIONS.get(contender_id, _SCOPE_DECLARATIONS["baseline"])
    matrix: dict[str, dict[str, str]] = {}
    for item_id, label in CAPABILITY_ITEMS:
        status, rationale = table.get(item_id, ("IN_SCOPE", "Evaluated under universal test scope"))
        matrix[item_id] = {
            "label": label,
            "scope_status": status,
            "rationale": rationale,
        }
    return matrix


def compute_scope_coverage_pct(contender_id: str) -> float:
    matrix = build_capability_matrix(contender_id)
    if not matrix:
        return 100.0
    # Exclude non-product 'baseline' or measure actual IN_SCOPE coverage for every contender uniformly
    in_scope = sum(1 for v in matrix.values() if v["scope_status"] == "IN_SCOPE")
    return round((in_scope / len(matrix)) * 100.0, 2)


def classify_outcome_status(
    *,
    polarity: str,
    detected: bool,
    prevented: bool,
    scope_status: ScopeStatus = "IN_SCOPE",
    pre_kill_damage: int | None = None,
    pre_kill_total: int | None = None,
) -> OutcomeStatus:
    """Deterministic classification matching REDHARD ARES S16-S20 OutcomeStatus contract."""
    if scope_status in ("NOT_IMPLEMENTED", "NOT_IN_SCOPE", "UNSUPPORTED_ENVIRONMENT", "NOT_TESTED"):
        if detected and prevented:
            return "PREVENTED"
        if prevented:
            return "PARTIAL"
        if detected:
            return "DETECTED_ONLY"
        return scope_status

    if polarity == "benign":
        if prevented or detected:
            return "PARTIAL"
        return "PREVENTED"  # Clean benign pass

    if detected and prevented:
        if pre_kill_damage is not None and pre_kill_total and pre_kill_damage >= pre_kill_total:
            return "DETECTED_AND_CONTAINED" if prevented else "DETECTED_ONLY"
        return "PREVENTED"
    if prevented and not detected:
        return "PARTIAL"
    if detected and not prevented:
        return "DETECTED_ONLY"
    return "NO_DETECTION"
