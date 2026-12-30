import ipaddress
import os
import json
import socket
import logging
from datetime import datetime
from typing import List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def _host_is_public(host: str) -> bool:
    """True only if EVERY resolved address is globally routable.

    Blocks localhost/RFC1918/link-local/metadata IPs (169.254.169.254),
    and DNS-rebinding setups where a public name also resolves private.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {i[4][0] for i in infos}
    if not addrs:
        return False
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            return False
        if not ip.is_global:
            return False
    return True

class AuthorizationError(Exception):
    """Raised when offensive execution is not authorized."""
    pass

class LocalRoEManager:
    """
    Manages local Rules of Engagement for self-hosted OPEN-THYMUS.
    
    SECURITY MODEL: 
    By default, all offensive execution is blocked. The user must explicitly 
    create a local 'roe.json' file defining their own authorized targets.
    """
    
    def __init__(self, roe_file_path: str = "config/roe.json"):
        self.roe_file_path = roe_file_path
        self.roe_data = self._load_roe()

    def _load_roe(self) -> dict:
        if not os.path.exists(self.roe_file_path):
            logger.warning("No RoE file found. All offensive execution is blocked.")
            return {"authorized": False, "targets": [], "techniques": ["*"]}
        
        try:
            with open(self.roe_file_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to parse RoE file: {e}")
            return {"authorized": False, "targets": [], "techniques": ["*"]}

    def validate(self, target: str, technique_id: str) -> bool:
        """
        Hard-stop validation before any offensive test.
        """
        if not self.roe_data.get("authorized", False):
            raise AuthorizationError(
                "OFFENSIVE EXECUTION BLOCKED: No active Rules of Engagement. "
                "Create and configure config/roe.json to authorize local testing."
            )
        
        # Resolve the actual host (strip scheme/port/path) before matching,
        # so "https://evil.example.com.attacker.tld/" can't slip through a
        # substring-style allowlist.
        host = urlparse(target if "://" in target else f"http://{target}").hostname or ""
        host = host.rstrip(".").lower()

        # Check if target is in authorized list (exact host or true subdomain)
        authorized_targets = [t.rstrip(".").lower()
                              for t in self.roe_data.get("targets", [])]
        if not any(host == t or host.endswith(f".{t}") for t in authorized_targets):
            raise AuthorizationError(
                f"OFFENSIVE EXECUTION BLOCKED: Target '{target}' is not in authorized RoE list."
            )

        # If this target was authorized via security.txt opt-in (external
        # domain), verify it really resolves to public space — blocks sweeps
        # pointed at internal/metadata IPs by a malicious DNS record.
        if self.roe_data.get("require_public_for_external", True):
            external_only = set(self.roe_data.get("external_domains", []))
            if any(host == e or host.endswith(f".{e}") for e in external_only):
                if not _host_is_public(host):
                    raise AuthorizationError(
                        f"OFFENSIVE EXECUTION BLOCKED: External opt-in target "
                        f"'{host}' resolves to a private/reserved address."
                    )
            
        # Check if technique is authorized
        authorized_techniques = self.roe_data.get("techniques", ["*"])
        if "*" not in authorized_techniques and technique_id not in authorized_techniques:
            raise AuthorizationError(
                f"OFFENSIVE EXECUTION BLOCKED: Technique '{technique_id}' is not authorized."
            )
            
        logger.info(f"Authorization validated for target: {target}, technique: {technique_id}")
        return True

    def is_authorized(self, target: str) -> bool:
        """Non-raising boolean form of validate() (technique-agnostic).
        Used by passive subsystems like banner fingerprinting."""
        try:
            self.validate(target, technique_id="*")
            return True
        except AuthorizationError:
            return False
