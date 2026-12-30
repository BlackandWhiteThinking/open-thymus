import hashlib
import json
from dataclasses import dataclass, field
from typing import Dict, Any, Optional


@dataclass
class Antibody:
    """
    A cryptographically signed defensive patch derived from a real offensive breach.

    Contains:
    - vulnerability_signature: Unique identifier for the vulnerability
    - patch_payload: The actual fix/patch (or remediation guidance)
    - source_hash: Proof of origin from a verified OPEN-THYMUS node
    - confidence: Confidence score based on successful local execution

    Attribution / trust fields (populated when publishing to the herd network):
    - technique_id: MITRE ATT&CK id (e.g. T1190) — the shareable signal
    - stack_fingerprint: Anonymized profile of the affected stack
      (e.g. "nginx/1.24|openssl/3.0") — lets other nodes self-match
    - node_id: Contributing node's identity
    - public_key_hex: Node's Ed25519 public key (registry verifies signatures)
    - signature: Hex Ed25519 signature over canonical_body()
    - confirmed_by: Reputation counter — incremented each time another node
      applies this antibody and reports it actually fixed the vuln. This is
      how the swarm decides what "the latest and greatest" really means.
    """
    vulnerability_signature: str
    patch_payload: str
    source_hash: str
    confidence: float
    technique_id: str = ""
    stack_fingerprint: str = ""
    node_id: str = ""
    public_key_hex: str = ""
    signature: str = ""
    confirmed_by: int = 0

    def canonical_body(self) -> bytes:
        """Deterministic serialization used for signing/verifying."""
        body = {
            "vulnerability_signature": self.vulnerability_signature,
            "patch_payload": self.patch_payload,
            "source_hash": self.source_hash,
            "confidence": self.confidence,
            "technique_id": self.technique_id,
            "stack_fingerprint": self.stack_fingerprint,
            "node_id": self.node_id,
            "public_key_hex": self.public_key_hex,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def content_hash(self) -> str:
        return hashlib.sha256(self.canonical_body()).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization (includes signature)."""
        d = json.loads(self.canonical_body().decode())
        d.update(
            {
                "signature": self.signature,
                "confirmed_by": self.confirmed_by,
                "content_hash": self.content_hash(),
            }
        )
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Antibody":
        """Create from dictionary."""
        return cls(
            vulnerability_signature=data["vulnerability_signature"],
            patch_payload=data["patch_payload"],
            source_hash=data["source_hash"],
            confidence=data["confidence"],
            technique_id=data.get("technique_id", ""),
            stack_fingerprint=data.get("stack_fingerprint", ""),
            node_id=data.get("node_id", ""),
            public_key_hex=data.get("public_key_hex", ""),
            signature=data.get("signature", ""),
            confirmed_by=data.get("confirmed_by", 0),
        )
