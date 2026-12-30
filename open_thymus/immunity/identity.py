"""Node identity for the herd network.

Each OPEN-THYMUS installation generates its own Ed25519 keypair on first run.
The public key is the node's identity: every antibody it contributes to the
global registry is cryptographically signed by this key, so attribution and
reputation are tamper-proof. Private keys never leave the local machine.
"""

import json
import logging
import os
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

logger = logging.getLogger(__name__)


class NodeIdentity:
    """Persistent Ed25519 identity for a local OPEN-THYMUS node."""

    def __init__(self, key_path: str = "data/node_identity.json"):
        self.key_path = key_path
        self._private_key: Ed25519PrivateKey = None
        self._public_key: Ed25519PublicKey = None
        self.node_id: str = None
        self._load_or_create()

    # ------------------------------------------------------------------ #

    def _load_or_create(self):
        if os.path.exists(self.key_path):
            with open(self.key_path, "r") as f:
                data = json.load(f)
            self._private_key = Ed25519PrivateKey.from_private_bytes(
                bytes.fromhex(data["private_key_hex"])
            )
            self._public_key = self._private_key.public_key()
            self.node_id = data["node_id"]
            logger.info(f"Loaded node identity: {self.node_id}")
        else:
            self._generate()

    def _generate(self):
        self._private_key = Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

        pub_raw = self._public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        priv_raw = self._private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )

        # Stable, human-readable node id derived from the public key.
        self.node_id = "thymus-" + pub_raw.hex()[:16]

        os.makedirs(os.path.dirname(self.key_path) or ".", exist_ok=True)
        # Create with 0600 from the start so the private key is never briefly
        # readable by other users (O_CREAT|O_EXCL + fdopen keeps it atomic).
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(
                {
                    "node_id": self.node_id,
                    "public_key_hex": pub_raw.hex(),
                    "private_key_hex": priv_raw.hex(),
                },
                f,
                indent=2,
            )
        logger.info(f"Generated new node identity: {self.node_id}")

    # ------------------------------------------------------------------ #

    @property
    def public_key_hex(self) -> str:
        return self._public_key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def sign(self, message: bytes) -> str:
        """Sign a message, returning hex-encoded signature."""
        return self._private_key.sign(message).hex()

    def verify(self, message: bytes, signature_hex: str) -> bool:
        """Verify a signature against any node's public key."""
        raise NotImplementedError("Use NodeIdentity.verify_signature()")

    @staticmethod
    def verify_signature(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
        """Verify a signature made by the holder of public_key_hex."""
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
            pub.verify(bytes.fromhex(signature_hex), message)
            return True
        except Exception:
            return False
