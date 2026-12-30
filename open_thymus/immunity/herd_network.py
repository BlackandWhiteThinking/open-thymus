import asyncio
import json
import logging
import os
from typing import List, Dict, Any, Optional

import aiohttp

from .antibody import Antibody
from .identity import NodeIdentity

logger = logging.getLogger(__name__)


class GlobalImmuneNetwork:
    """
    Decentralized sharing of defensive antibodies — the collective-improvement loop.

    How the swarm gets better over time:
      1. Every node breaches/patches its OWN systems locally.
      2. It publishes a SIGNED antibody (technique + anonymized stack fingerprint
         + remediation) to the registry. Nothing leaves the machine unless
         telemetry is explicitly enabled in config.
      3. Other nodes pull antibodies ranked by reputation (confirmed_by /
         confidence), apply them preemptively, then POST a "confirmation" back.
      4. Confirmed antibodies rise; poisoned/unhelpful ones are ignored or
         reported. Reputation is tied to Ed25519 node keys so it can't be
         Sybil-farmed cheaply.

    Registry transport is plain HTTPS JSON; swap in IPFS/libp2p later without
    touching callers.
    """

    def __init__(self, config: Dict[str, Any], identity: Optional[NodeIdentity] = None):
        self.registry_url = config.get(
            "registry_url", "https://open-thymus-registry.example.com"
        ).rstrip("/")
        # Privacy switch: contributes nothing externally unless enabled.
        self.telemetry_enabled = config.get("telemetry_enabled", False)
        # Minimum reputation before we trust a remote antibody enough to patch.
        self.min_confidence = config.get("min_confidence", 0.3)
        self.timeout = aiohttp.ClientTimeout(total=config.get("timeout_seconds", 30))
        self.identity = identity or NodeIdentity(
            config.get("identity_path", "data/node_identity.json")
        )
        # Offline fallback: local outbox/inbox so the loop still works peer-to-peer
        # via files when no registry is reachable (or for air-gapped labs).
        self.outbox_path = config.get("outbox_path", "data/herd_outbox.jsonl")
        self.inbox_path = config.get("inbox_path", "data/herd_inbox.jsonl")

    @property
    def node_id(self) -> str:
        return self.identity.node_id

    # ------------------------------------------------------------------ #
    # Publishing (feedback INTO the network)
    # ------------------------------------------------------------------ #

    async def broadcast_antibody(self, antibody: Antibody) -> bool:
        """Sign and push a newly discovered fix to the global network."""
        antibody.node_id = self.node_id
        antibody.public_key_hex = self.identity.public_key_hex
        antibody.signature = self.identity.sign(antibody.canonical_body())

        if not self.telemetry_enabled:
            logger.info(
                "Telemetry disabled — antibody stored in local outbox only "
                f"({antibody.vulnerability_signature}). Enable telemetry_enabled "
                "in config to contribute to the herd."
            )
            self._append_jsonl(self.outbox_path, antibody.to_dict())
            return False

        logger.info(f"Broadcasting antibody: {antibody.vulnerability_signature}")
        try:
            async with aiohttp.ClientSession(timeout=self.timeout) as session:
                async with session.post(
                    f"{self.registry_url}/antibodies",
                    json=antibody.to_dict(),
                ) as response:
                    if response.status in (200, 201):
                        logger.info("Antibody broadcast successful")
                        return True
                    logger.warning(f"Antibody broadcast failed: {response.status}")
        except Exception as e:
            logger.error(f"Failed to broadcast antibody: {e}")
        # Registry unreachable — queue for retry on next cycle.
        self._append_jsonl(self.outbox_path, antibody.to_dict())
        return False

    async def flush_outbox(self) -> int:
        """Retry publishing anything queued while offline. Returns count sent."""
        if not self.telemetry_enabled or not os.path.exists(self.outbox_path):
            return 0
        pending = self._read_jsonl(self.outbox_path)
        remaining, sent = [], 0
        for data in pending:
            if await self._post_antibody(data):
                sent += 1
            else:
                remaining.append(data)
        self._write_jsonl(self.outbox_path, remaining)
        if sent:
            logger.info(f"Flushed {sent} queued antibodies to registry")
        return sent

    async def _post_antibody(self, data: Dict[str, Any]) -> bool:
        try:
            async with aiohttp.ClientSession(timeout=self.timeout) as session:
                async with session.post(
                    f"{self.registry_url}/antibodies", json=data
                ) as response:
                    return response.status in (200, 201)
        except Exception:
            return False

    # ------------------------------------------------------------------ #
    # Consuming (learning FROM the network)
    # ------------------------------------------------------------------ #

    async def fetch_latest_antibodies(self, limit: int = 100) -> List[Antibody]:
        """Pull latest antibodies, signature-verified and reputation-ranked."""
        results: List[Antibody] = []
        try:
            async with aiohttp.ClientSession(timeout=self.timeout) as session:
                async with session.get(
                    f"{self.registry_url}/antibodies?limit={limit}"
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        results.extend(
                            Antibody.from_dict(a) for a in data.get("antibodies", [])
                        )
                    else:
                        logger.warning(f"Failed to fetch antibodies: {response.status}")
        except Exception as e:
            logger.error(f"Registry unreachable ({e}); falling back to local inbox")

        # Local inbox (peer drops / curated seed feed) always merged in.
        results.extend(
            Antibody.from_dict(a) for a in self._read_jsonl(self.inbox_path)
        )

        verified = []
        for ab in results:
            if not ab.signature or not ab.public_key_hex:
                logger.warning(
                    f"Dropping unsigned antibody from {ab.node_id or 'unknown'}"
                )
                continue
            if not NodeIdentity.verify_signature(
                ab.public_key_hex, ab.canonical_body(), ab.signature
            ):
                logger.warning(
                    f"Dropping antibody with BAD SIGNATURE from {ab.node_id}"
                )
                continue
            if ab.confidence < self.min_confidence:
                logger.debug(f"Skipping low-confidence antibody {ab.content_hash()[:8]}")
                continue
            verified.append(ab)

        # Dedupe by content hash, keep highest reputation copy.
        best: Dict[str, Antibody] = {}
        for ab in verified:
            cur = best.get(ab.content_hash())
            if cur is None or self._reputation(ab) > self._reputation(cur):
                best[ab.content_hash()] = ab

        ranked = sorted(best.values(), key=self._reputation, reverse=True)
        logger.info(
            f"Received {len(ranked)} verified antibodies "
            f"(top reputation: {self._reputation(ranked[0]) if ranked else 0})"
        )
        return ranked[:limit]

    @staticmethod
    def _reputation(ab: Antibody) -> float:
        """Swarm-trust score: confirmations weighted above self-reported confidence."""
        return ab.confidence * (1.0 + ab.confirmed_by)

    # ------------------------------------------------------------------ #
    # Confirmation feedback (makes good fixes rise, bad ones die)
    # ------------------------------------------------------------------ #

    async def confirm_antibody(self, antibody: Antibody, fixed: bool = True) -> None:
        """Report that applying this antibody did/didn't resolve the weakness."""
        payload = {
            "content_hash": antibody.content_hash(),
            "node_id": self.node_id,
            "fixed": fixed,
            "signature": self.identity.sign(
                f"{antibody.content_hash()}|{fixed}".encode()
            ),
        }
        if not self.telemetry_enabled:
            logger.debug("Telemetry disabled — confirmation not sent")
            return
        try:
            async with aiohttp.ClientSession(timeout=self.timeout) as session:
                async with session.post(
                    f"{self.registry_url}/confirmations", json=payload
                ) as response:
                    if response.status not in (200, 201):
                        logger.warning(f"Confirmation rejected: {response.status}")
        except Exception as e:
            logger.error(f"Failed to send confirmation: {e}")

    # ------------------------------------------------------------------ #
    # File helpers (offline outbox/inbox)
    # ------------------------------------------------------------------ #

    @staticmethod
    def _append_jsonl(path: str, record: Dict[str, Any]):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a") as f:
            f.write(json.dumps(record) + "\n")

    @staticmethod
    def _read_jsonl(path: str) -> List[Dict[str, Any]]:
        if not os.path.exists(path):
            return []
        out = []
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return out

    @staticmethod
    def _write_jsonl(path: str, records: List[Dict[str, Any]]):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
