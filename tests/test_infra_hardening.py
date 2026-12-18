"""Regression tests for HardRed infrastructure hardening, VBox recovery, and speedups."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from vgt_hardred.adapters.gedefense import GeDefenseAdapter
from vgt_hardred.errors import BenchmarkError
from vgt_hardred.runners import waf_corpus
from vgt_hardred.vm_control import VMConfig, VMController


def _make_vm_cfg() -> VMConfig:
    return VMConfig(
        name="GeDefense-Pentest-Server",
        vboxmanage="VBoxManage.exe",
        ssh_exe="ssh.exe",
        scp_exe="scp.exe",
        ssh_key="key.pem",
        control_host="127.0.0.1",
        control_port=2222,
        control_user="pentest",
        target_ip="192.168.56.50",
        http_base_url="http://192.168.56.50",
        https_base_url="https://192.168.56.50",
        remote_work_dir="/tmp/hardred-work",
        sandbox_root="/tmp/hardred-sandbox",
        shm_sandbox_root="/dev/shm/hardred-sandbox",
        attacker_source_ip="192.168.56.1",
    )


def test_ssh_retries_once_on_transient_timeout(monkeypatch) -> None:
    vm = VMController(_make_vm_cfg())
    calls = {"n": 0}

    def fake_run(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise subprocess.TimeoutExpired(cmd="ssh.exe", timeout=10)
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="OK\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("vgt_hardred.vm_control.time.sleep", lambda *_: None)
    rc, out, _ = vm.ssh("echo OK", timeout_sec=10, retries=1)
    assert rc == 0
    assert out.strip() == "OK"
    assert calls["n"] == 2


def test_restore_handles_livesnapshotting_and_offline_snapshot_never_uses_live(monkeypatch) -> None:
    vm = VMController(_make_vm_cfg())
    recorded: list[list[str]] = []

    def fake_run_local(args, timeout_sec=60):
        recorded.append(list(args))
        if "showvminfo" in args:
            return subprocess.CompletedProcess(args=args, returncode=0, stdout='VMState="livesnapshotting"\n', stderr="")
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="ok\n", stderr="")

    monkeypatch.setattr(vm, "_run_local", fake_run_local)
    monkeypatch.setattr(vm, "wait_for_ssh", lambda max_wait_sec=120: None)
    monkeypatch.setattr("vgt_hardred.vm_control.time.sleep", lambda *_: None)

    vm.restore_and_boot_snapshot("03q-gedefense-6.4.3-clean", settle_sec=0)
    assert any("controlvm" in cmd and "poweroff" in cmd for cmd in recorded)
    assert any("snapshot" in cmd and "restore" in cmd for cmd in recorded)

    recorded.clear()
    monkeypatch.setattr(vm, "ssh", lambda *a, **kw: (0, "", ""))

    def fake_offline(args, timeout_sec=60):
        recorded.append(list(args))
        if "showvminfo" in args:
            return subprocess.CompletedProcess(args=args, returncode=0, stdout='VMState="poweroff"\n', stderr="")
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(vm, "_run_local", fake_offline)
    vm.take_clean_offline_snapshot("03q-clean", "desc")
    snap_cmds = [c for c in recorded if "snapshot" in c and "take" in c]
    assert len(snap_cmds) == 1
    assert "--live" not in snap_cmds[0]


def test_gedefense_prepare_rejects_contaminated_allowlist_snapshot() -> None:
    vm = MagicMock()
    vm.cfg = _make_vm_cfg()
    vm.ssh.return_value = (0, json.dumps({"allowlist": ["10.0.2.2/32", "192.168.56.1/32"], "contaminated": "192.168.56.1/32"}), "")
    adapter = GeDefenseAdapter(vm)
    with pytest.raises(BenchmarkError, match="Snapshot contamination"):
        adapter._verify_clean_attacker_allowlist()


def test_gotestwaf_uses_fast_local_lab_settings() -> None:
    assert waf_corpus._GTW_WORKERS == "16"
    assert waf_corpus._GTW_SEND_DELAY_MS == "0"
    assert int(waf_corpus._GTW_RANDOM_DELAY_MS) == 1  # >= 1 prevents Go rand.Intn(0) panic
