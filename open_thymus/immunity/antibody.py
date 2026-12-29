from dataclasses import dataclass
from typing import Dict, Any

@dataclass
class Antibody:
    """
    A cryptographically signed defensive patch derived from a real offensive breach.
    
    Contains:
    - vulnerability_signature: Unique identifier for the vulnerability
    - patch_payload: The actual fix/patch
    - source_hash: Proof of origin from a verified OPEN-THYMUS node
    - confidence: Confidence score based on successful local execution
    """
    vulnerability_signature: str
    patch_payload: str
    source_hash: str
    confidence: float
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "vulnerability_signature": self.vulnerability_signature,
            "patch_payload": self.patch_payload,
            "source_hash": self.source_hash,
            "confidence": self.confidence
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Antibody':
        """Create from dictionary."""
        return cls(
            vulnerability_signature=data["vulnerability_signature"],
            patch_payload=data["patch_payload"],
            source_hash=data["source_hash"],
            confidence=data["confidence"]
        )
