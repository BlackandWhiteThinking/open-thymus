"""Tests for the closed learning loop: fingerprinting, matching, remediation."""
import json
import os

import pytest

from open_thymus.core.fingerprint import StackFingerprinter, parse_banner
from open_thymus.core.remediation import RemediationEngine, PatchApplier
from open_thymus.immunity.antibody import Antibody


# --------------------------- fingerprinting ------------------------------- #

def test_parse_banner():
    assert parse_banner("nginx/1.24.0") == {"name": "nginx", "version": "1.24.0"}
    assert parse_banner("PHP/8.1.2") == {"name": "php", "version": "8.1.2"}
    assert parse_banner("") is None
    assert parse_banner("WeirdServer") == {"name": "weirdserver", "version": ""}


def test_inventory_loading(tmp_path):
    inv = tmp_path / "inventory.json"
    inv.write_text(json.dumps({
        "components": [{"name": "Nginx", "version": "1.24.0"},
                       {"name": "openssl", "version": "3.0.8"}],
        "cves": ["cve-2023-44487"],
    }))
    fp = StackFingerprinter(inventory_path=str(inv), probe_enabled=False)
    profile = fp.load_inventory()
    assert "nginx/1.24.0" in profile["services"]
    assert profile["versions"]["openssl"] == "3.0.8"
    assert "CVE-2023-44487" in profile["cves"]
    canonical = StackFingerprinter.fingerprint_string(profile)
    assert canonical == "nginx/1.24.0|openssl/3.0.8"  # sorted, deterministic


def test_inventory_corrupt_is_safe(tmp_path):
    inv = tmp_path / "inventory.json"
    inv.write_text("{not json")
    fp = StackFingerprinter(inventory_path=str(inv), probe_enabled=False)
    assert fp.load_inventory()["services"] == []


def test_probe_blocked_for_metadata_ip():
    """A target resolving to cloud metadata must never be probed."""
    class NoRoE:
        def is_authorized(self, t):
            return True
    fp = StackFingerprinter(roe_manager=NoRoE(), inventory_path=None,
                            probe_enabled=True)
    assert fp._allowed_to_probe("http://169.254.169.254/latest/meta-data/") is False


@pytest.mark.asyncio
async def test_scan_merges_inventory_only_when_probes_off(tmp_path):
    inv = tmp_path / "inventory.json"
    inv.write_text(json.dumps({"components": [{"name": "apache", "version": "2.4.57"}]}))
    fp = StackFingerprinter(inventory_path=str(inv), probe_enabled=False)
    profile = await fp.scan(["http://localhost:1"])
    assert "apache/2.4.57" in profile["services"]


# ----------------------------- remediation -------------------------------- #

def test_remediation_engine_generates_real_payload():
    engine = RemediationEngine()
    payload = engine.generate("T1110", "nginx/1.24.0|openssl/3.0.8", "evidence blob")
    assert "Harden authentication" in payload
    assert "limit_req_zone" in payload          # nginx artifact selected by fingerprint
    assert "evidence-digest:" in payload
    assert "TODO" not in payload


def test_remediation_cve_family_fallback():
    engine = RemediationEngine()
    payload = engine.generate("CVE-2023-44487", "nginx/1.24.0")
    # unknown technique id -> default containment guidance, still non-empty
    assert len(payload) > 50
    assert "TODO" not in payload


# ------------------------------ patcher ----------------------------------- #

class _AB:
    technique_id = "T1110"
    patch_payload = "hello"


def test_patch_applier_no_hooks_returns_false(tmp_path):
    applier = PatchApplier(hooks_path=str(tmp_path / "missing.json"), dry_run=False)
    assert applier.apply(_AB()) is False


def test_patch_applier_dry_run_does_not_execute(tmp_path):
    marker = tmp_path / "ran"
    hooks = tmp_path / "hooks.json"
    hooks.write_text(json.dumps({"hooks": [
        {"id": "t", "match_technique": ["*"], "command": f"touch {marker}"}]}))
    applier = PatchApplier(hooks_path=str(hooks), dry_run=True)
    assert applier.apply(_AB()) is False
    assert not marker.exists()


def test_patch_applier_executes_hook_and_verifies(tmp_path):
    hooks = tmp_path / "hooks.json"
    out = tmp_path / "got.txt"
    hooks.write_text(json.dumps({"hooks": [
        {"id": "cat", "match_technique": ["T1110"],
         "command": f"sh -c 'cat > {out}'"}]}))
    applier = PatchApplier(hooks_path=str(hooks), dry_run=False)
    assert applier.apply(_AB()) is True
    assert out.read_text() == "hello"   # payload arrived on stdin, unmodified


def test_patch_applier_failed_hook_not_verified(tmp_path):
    hooks = tmp_path / "hooks.json"
    hooks.write_text(json.dumps({"hooks": [
        {"id": "bad", "match_technique": ["*"], "command": "false"}]}))
    applier = PatchApplier(hooks_path=str(hooks), dry_run=False)
    assert applier.apply(_AB()) is False


# --------------------- orchestrator matching (tiers) ---------------------- #

@pytest.mark.asyncio
async def test_vulnerability_matching_tiers():
    from open_thymus.core import OPENThymusOrchestrator
    orch = OPENThymusOrchestrator(config_path="config/settings.example.json")

    stack = {"services": ["nginx/1.24.0", "openssl/3.0.8"],
             "versions": {"nginx": "1.24.0"}, "cves": ["CVE-2023-44487"]}

    # Tier 1: CVE in signature AND in our inventory -> vulnerable
    orch._pending_antibody_fp = "nginx/1.24"
    assert await orch._is_vulnerable(stack, "CVE-2023-44487:abc123def456") is True

    # Tier 3: technique + component overlap -> vulnerable
    orch._pending_antibody_fp = "nginx/1.24|shiro/1.9"
    assert await orch._is_vulnerable(stack, "T1190:deadbeefcafe") is True

    # Technique known but no component overlap -> NOT vulnerable (no spam)
    orch._pending_antibody_fp = "wordpress/6.4"
    assert await orch._is_vulnerable(stack, "T1190:deadbeefcafe") is False

    # Unknown technique, no fingerprint -> conservative false
    orch._pending_antibody_fp = ""
    assert await orch._is_vulnerable(stack, "T9999:ffffffffffff") is False


@pytest.mark.asyncio
async def test_generate_antibody_is_real_not_placeholder():
    from open_thymus.core import OPENThymusOrchestrator
    orch = OPENThymusOrchestrator(config_path="config/settings.example.json")

    class Result:
        confidence = 0.9
        evidence = {"http_status": 200, "marker": "leaked"}

    threat = {"mitre_id": "T1110", "stack_fingerprint": "nginx/1.24.0"}
    ab = await orch._generate_antibody("https://internal.example.com", threat, Result())
    assert isinstance(ab, Antibody)
    assert "TODO" not in ab.patch_payload
    assert "Harden authentication" in ab.patch_payload
    assert ab.vulnerability_signature.startswith("T1110:")
    # anonymization: signature must not embed the raw hostname
    assert "example.com" not in ab.vulnerability_signature
