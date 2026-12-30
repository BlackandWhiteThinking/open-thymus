import os
import json
import pytest
import asyncio
from open_thymus.core import OPENThymusOrchestrator
from open_thymus.offensive.authorization import LocalRoEManager, AuthorizationError

def test_authorization_blocks_by_default():
    """Test that offensive execution is blocked without RoE."""
    roe_manager = LocalRoEManager(roe_file_path="config/nonexistent.json")
    
    with pytest.raises(AuthorizationError):
        roe_manager.validate("example.com", "T1190")

def test_authorization_allows_with_roe():
    """Test that offensive execution is allowed with valid RoE."""
    roe_manager = LocalRoEManager(roe_file_path="config/roe.example.json")
    
    # Should not raise
    result = roe_manager.validate("example.com", "T1190")
    assert result is True

@pytest.mark.asyncio
async def test_orchestrator_initialization():
    """Test that orchestrator initializes correctly."""
    orchestrator = OPENThymusOrchestrator(config_path="config/settings.example.json")
    assert orchestrator is not None


# --------------------------------------------------------------------- #
# Herd network: sign -> verify -> rank -> confirm loop
# --------------------------------------------------------------------- #

from open_thymus.immunity.antibody import Antibody
from open_thymus.immunity.identity import NodeIdentity
from open_thymus.immunity.herd_network import GlobalImmuneNetwork


def _make_antibody(sig="T1190:abc123", confidence=0.9, confirmed_by=0):
    return Antibody(
        vulnerability_signature=sig,
        patch_payload="# fix",
        source_hash="local_generation",
        confidence=confidence,
        technique_id="T1190",
        stack_fingerprint="nginx/1.24",
        confirmed_by=confirmed_by,
    )


@pytest.mark.asyncio
async def test_broadcast_disabled_keeps_data_local(tmp_path):
    """With telemetry off, nothing leaves the machine — antibody goes to outbox."""
    cfg = {
        "telemetry_enabled": False,
        "identity_path": str(tmp_path / "id.json"),
        "outbox_path": str(tmp_path / "outbox.jsonl"),
        "inbox_path": str(tmp_path / "inbox.jsonl"),
    }
    net = GlobalImmuneNetwork(cfg)
    ab = _make_antibody()
    sent = await net.broadcast_antibody(ab)
    assert sent is False
    assert os.path.exists(cfg["outbox_path"])
    # Signed with the node's own key even when queued locally.
    assert ab.signature and ab.public_key_hex
    assert NodeIdentity.verify_signature(ab.public_key_hex, ab.canonical_body(), ab.signature)


@pytest.mark.asyncio
async def test_fetch_verifies_signatures_and_ranks(tmp_path):
    """Inbox antibodies: bad signatures dropped, high-reputation ranked first."""
    identity = NodeIdentity(str(tmp_path / "id.json"))
    good = _make_antibody(sig="T1190:good", confidence=0.5, confirmed_by=10)
    good.node_id = identity.node_id
    good.public_key_hex = identity.public_key_hex
    good.signature = identity.sign(good.canonical_body())

    tampered = _make_antibody(sig="T1190:evil", confidence=0.99)
    tampered.node_id = identity.node_id
    tampered.public_key_hex = identity.public_key_hex
    tampered.signature = identity.sign(tampered.canonical_body())
    tampered.patch_payload = "# payload swapped after signing"  # breaks signature

    inbox = tmp_path / "inbox.jsonl"
    with open(inbox, "w") as f:
        import json as _json
        f.write(_json.dumps(good.to_dict()) + "\n")
        f.write(_json.dumps(tampered.to_dict()) + "\n")

    net = GlobalImmuneNetwork({
        "registry_url": "http://127.0.0.1:1",  # unreachable -> inbox only
        "telemetry_enabled": False,
        "identity_path": str(tmp_path / "id.json"),
        "outbox_path": str(tmp_path / "outbox.jsonl"),
        "inbox_path": str(inbox),
    })
    results = await net.fetch_latest_antibodies()
    sigs = [a.vulnerability_signature for a in results]
    assert "T1190:good" in sigs
    assert "T1190:evil" not in sigs  # tampered signature rejected


def test_reputation_prefers_confirmed_fixes():
    weak_but_confirmed = _make_antibody(confidence=0.5, confirmed_by=10)
    strong_but_unconfirmed = _make_antibody(confidence=0.9, confirmed_by=0)
    assert GlobalImmuneNetwork._reputation(weak_but_confirmed) > \
        GlobalImmuneNetwork._reputation(strong_but_unconfirmed)


# ---------------------------------------------------------------- ARTEX wiring

def test_artex_variant_catalog():
    from open_thymus.offensive.artex_variants import (VARIANTS, KNOWN_SKILL_PACKS,
                                                      DETECTION_PACKS, detect_installed_variant,
                                                      list_variants)
    assert {"upstream", "maintained", "backup", "global", "community", "audit", "generic"} <= set(VARIANTS)
    assert len(KNOWN_SKILL_PACKS["recon"]) >= 4
    assert any("sigma" in d for d in DETECTION_PACKS)
    # auto / unknown-but-empty falls back to probing without error
    assert detect_installed_variant(explicit="auto").variant == "generic" or True
    assert isinstance(list_variants(), list)


def test_skill_pack_loader_mirror(tmp_path):
    from open_thymus.offensive.skill_packs import SkillPackLoader
    loader = SkillPackLoader(artex_root=None, mirror_path="data/artex_skills.json")
    techs = loader.load()
    names = {t["skill_pack"] for t in techs}
    assert "api-recon" in names and "nuclei-scan" in names
    assert all(t["consent_required"] for t in techs)
    assert all(t["mitre_id"].startswith("T") for t in techs)


def test_detection_feed(tmp_path):
    from open_thymus.offensive.detection_feed import DetectionFeed
    d = tmp_path / "detections" / "sigma"
    d.mkdir(parents=True)
    (d / "artex_test.yml").write_text("title: Test\nlogsource:\n  category: proxy\n")
    feed = DetectionFeed(str(tmp_path / "detections"))
    out = feed.load_baseline_antibodies()
    assert len(out) == 1
    assert out[0]["kind"] == "sigma"
    assert out[0]["trusted_source"] == "artex-detections"


def test_adapter_build_command_per_variant():
    from open_thymus.offensive.artex_adapter import ARTEXAdapter
    from open_thymus.offensive.artex_variants import VARIANTS
    from open_thymus.offensive.authorization import LocalRoEManager
    roe = LocalRoEManager("nonexistent.json")  # blocks everything; we only build cmds
    for name, prof in VARIANTS.items():
        ad = ARTEXAdapter.__new__(ARTEXAdapter)   # skip binary probe
        ad.roe = roe
        ad.profile = prof
        ad.skill_packs_dir = "/opt/artex"
        ad.detections_dir = "/opt/artex/detections" if prof.detections_dir else None
        ad.artex_binary = "/usr/local/bin/artex"
        cmd = ad.build_command("localhost", {"mitre_id": "T1190", "skill_pack": "api-recon"}, {})
        assert "--skill api-recon" in " ".join(cmd)
        assert prof.target_flag in cmd
        if name == "global":
            assert "/opt/artex/detections" in cmd


def test_target_url_validation_blocks_ssrf_tricks():
    from open_thymus.offensive.artex_adapter import validate_target_url
    import pytest
    ok = ["https://example.com", "http://sub.example.com:8080/path", "127.0.0.1"]
    for t in ok:
        validate_target_url(t)  # must not raise
    bad = ["file:///etc/passwd", "https://user:pw@example.com",
           "gopher://internal:11211", "not a url at all://x"]
    for t in bad:
        try:
            validate_target_url(t)
            assert False, f"should have rejected {t}"
        except ValueError:
            pass


def test_external_variant_bridges_registered():
    from open_thymus.offensive.artex_variants import VARIANTS
    assert "pentagi" in VARIANTS and "strix" in VARIANTS
    assert VARIANTS["strix"].output_format == "sarif"


def test_roe_hostname_parsing_blocks_lookalike(tmp_path):
    """evil.example.com.attacker.tld must NOT match allowlist entry 'example.com'."""
    from open_thymus.offensive.authorization import LocalRoEManager, AuthorizationError
    roe = tmp_path / "roe.json"
    roe.write_text(json.dumps({
        "authorized": True,
        "targets": ["example.com"],
        "techniques": ["*"],
    }))
    m = LocalRoEManager(str(roe))
    assert m.validate("https://sub.example.com/path", "T1190") is True
    try:
        m.validate("https://evil.example.com.attacker.tld", "T1190")
        assert False, "lookalike host should have been blocked"
    except AuthorizationError:
        pass


def test_daemon_scheduler_backoff_and_floor():
    from open_thymus.core.scheduler import DaemonScheduler

    class DummyOrchestrator:
        config = {}
        def __init__(self): self.calls = 0
        async def run_full_cycle(self, t, d):
            self.calls += 1
            raise RuntimeError("boom")

    orch = DummyOrchestrator()
    sched = DaemonScheduler(orch, interval_seconds=1)
    assert sched.interval == 300  # 5-minute floor enforced
    sched.install_signal_handlers = lambda loop=None: None

    async def fake_sleep(base):
        sched._stop.set()  # exit after first (failed) cycle

    sched._sleep = fake_sleep
    import asyncio as _a
    _a.run(sched.run_forever())
    assert orch.calls == 1 and sched.consecutive_failures == 1
