"""End-to-end registry tests: real signed Antibodies from NodeIdentity nodes
flow through publish -> fetch -> confirm -> rank -> report -> quarantine."""

import os
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from open_thymus.immunity.antibody import Antibody
from open_thymus.immunity.identity import NodeIdentity
from registry.app import Repository, create_app


@pytest.fixture()
def client():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    app = create_app(Repository(path))
    yield TestClient(app)
    for suffix in ("", "-wal", "-shm"):
        try:
            os.unlink(path + suffix)
        except OSError:
            pass


def make_node(tmp_path, name):
    return NodeIdentity(str(tmp_path / f"{name}.json"))


def make_antibody(identity, sig="CVE-TEST-0001", payload="upgrade libfoo>=1.2",
                  confidence=0.8, technique="T1190", stack="nginx/1.24|openssl/3.0"):
    ab = Antibody(
        vulnerability_signature=sig, patch_payload=payload,
        source_hash="src-hash-abc", confidence=confidence,
        technique_id=technique, stack_fingerprint=stack,
    )
    ab.node_id = identity.node_id
    ab.public_key_hex = identity.public_key_hex
    ab.signature = identity.sign(ab.canonical_body())
    return ab


class TestPublish:
    def test_valid_signed_antibody_accepted(self, client, tmp_path):
        node = make_node(tmp_path, "n1")
        ab = make_antibody(node)
        r = client.post("/antibodies", json=ab.to_dict())
        assert r.status_code == 201
        body = r.json()
        assert body["status"] == "accepted" and body["new"] is True
        # duplicate publish -> deduped
        r2 = client.post("/antibodies", json=ab.to_dict())
        assert r2.status_code == 201 and r2.json()["new"] is False

    def test_tampered_payload_rejected(self, client, tmp_path):
        node = make_node(tmp_path, "n2")
        ab = make_antibody(node)
        data = ab.to_dict()
        data["patch_payload"] = "rm -rf /"  # signature no longer covers body
        r = client.post("/antibodies", json=data)
        assert r.status_code == 403
        assert "SIGNATURE" in r.json()["detail"]

    def test_unsigned_and_malformed_rejected(self, client, tmp_path):
        node = make_node(tmp_path, "n3")
        ab = make_antibody(node)
        data = ab.to_dict()
        data["signature"] = ""
        assert client.post("/antibodies", json=data).status_code == 400
        bad_conf = make_antibody(node, sig="X").to_dict()
        bad_conf["confidence"] = 5.0
        assert client.post("/antibodies", json=bad_conf).status_code == 400


class TestFetchAndRank:
    def test_feed_matches_client_expectations(self, client, tmp_path):
        """Registry response shape must parse with Antibody.from_dict and
        verify with the node-side verifier (what herd_network does)."""
        node = make_node(tmp_path, "n4")
        ab = make_antibody(node)
        client.post("/antibodies", json=ab.to_dict())
        feed = client.get("/antibodies?limit=10").json()
        assert len(feed["antibodies"]) == 1
        got = Antibody.from_dict(feed["antibodies"][0])
        assert NodeIdentity.verify_signature(
            got.public_key_hex, got.canonical_body(), got.signature)

    def test_ranking_by_reputation(self, client, tmp_path):
        n1, n2 = make_node(tmp_path, "a"), make_node(tmp_path, "b")
        low = make_antibody(n1, sig="LOW", confidence=0.4)
        high = make_antibody(n2, sig="HIGH", confidence=0.6)
        for ab in (low, high):
            client.post("/antibodies", json=ab.to_dict())
        # three distinct nodes confirm HIGH
        for i in range(3):
            conf = make_node(tmp_path, f"c{i}")
            payload = {"content_hash": high.content_hash(),
                       "node_id": conf.node_id, "fixed": True,
                       "signature": conf.sign(
                           f"{high.content_hash()}|True".encode())}
            assert client.post("/confirmations", json=payload).status_code == 201
        ranked = client.get("/antibodies").json()["antibodies"]
        assert ranked[0]["vulnerability_signature"] == "HIGH"
        assert ranked[0]["confirmed_by"] == 3

    def test_filters(self, client, tmp_path):
        node = make_node(tmp_path, "f")
        client.post("/antibodies", json=make_antibody(
            node, technique="T1190", stack="nginx/1.24").to_dict())
        client.post("/antibodies", json=make_antibody(
            node, sig="OTHER", technique="T1059", stack="iis/10").to_dict())
        assert len(client.get("/antibodies?technique=T1190").json()["antibodies"]) == 1
        assert len(client.get("/antibodies?stack=iis").json()["antibodies"]) == 1


class TestConfirmations:
    def test_bad_signature_rejected(self, client, tmp_path):
        pub = make_node(tmp_path, "pub")
        ab = make_antibody(pub)
        client.post("/antibodies", json=ab.to_dict())
        attacker = make_node(tmp_path, "attacker")
        forged = {"content_hash": ab.content_hash(),
                  "node_id": pub.node_id,  # impersonate publisher's node id
                  "fixed": True,
                  "signature": attacker.sign(f"{ab.content_hash()}|True".encode())}
        assert client.post("/confirmations", json=forged).status_code == 403

    def test_double_confirmation_counted_once(self, client, tmp_path):
        pub, conf = make_node(tmp_path, "p2"), make_node(tmp_path, "cf")
        ab = make_antibody(pub)
        client.post("/antibodies", json=ab.to_dict())
        payload = {"content_hash": ab.content_hash(), "node_id": conf.node_id,
                   "fixed": True,
                   "signature": conf.sign(f"{ab.content_hash()}|True".encode())}
        client.post("/confirmations", json=payload)
        again = client.post("/confirmations", json=payload).json()
        assert again["confirmed_by"] == 1

    def test_unknown_antibody_404(self, client, tmp_path):
        conf = make_node(tmp_path, "cf2")
        r = client.post("/confirmations", json={
            "content_hash": "deadbeef" * 8, "node_id": conf.node_id, "fixed": True,
            "signature": conf.sign(b"x")})
        assert r.status_code == 404


class TestReportsQuarantine:
    def test_quorum_quarantines_and_hides_from_feed(self, client, tmp_path):
        pub = make_node(tmp_path, "victim")
        ab = make_antibody(pub)
        h = ab.content_hash()
        client.post("/antibodies", json=ab.to_dict())
        for i in range(3):
            reporter = make_node(tmp_path, f"r{i}")
            r = client.post(f"/antibodies/{h}/report",
                            json={"public_key_hex": reporter.public_key_hex,
                                  "reason": "payload breaks systems"})
            assert r.status_code == 201
        assert client.get("/antibodies").json()["antibodies"] == []
        stats = client.get("/stats").json()
        assert stats["quarantined"] == 1


class TestOps:
    def test_healthz(self, client):
        assert client.get("/healthz").json() == {"status": "ok"}

    def test_rate_limit(self, client):
        tripped = False
        for _ in range(130):
            r = client.get("/antibodies")
            if r.status_code == 429:
                tripped = True
                break
        assert tripped, "rate limiter never tripped"
