import os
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
