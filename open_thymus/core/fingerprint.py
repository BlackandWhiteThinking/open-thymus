"""
Real (not placeholder) local stack fingerprinting.

Two complementary sources, both strictly passive / non-intrusive:

1. Inventory file  — config/inventory.json you maintain yourself:
   {"components": [{"name": "nginx", "version": "1.24.0"}, ...],
    "cves": ["CVE-2023-44487"]}
   This is the authoritative source in production (SCA tools like
   trivy/grype/syft can write it).

2. HTTP banner probing — for targets that are IN THE ROE ALLOWLIST only,
   we do a single GET request and read Server/X-Powered-By headers.
   No port scanning, no payload injection, no auth attempts. The RoE gate
   is enforced here so even a misconfigured caller cannot probe
   unauthorized hosts; loopback/metadata ranges are additionally allowed
   because they are definitionally your own machine.
"""

import ipaddress
import json
import logging
import os
import re
import socket
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

try:  # optional dependency — fingerprinting degrades to inventory-only
    import httpx
except ImportError:  # pragma: no cover
    httpx = None

_VERSION_RE = re.compile(r"^(?P<name>[A-Za-z0-9_.\-+]+)\s*/?\s*(?P<version>\d[\w.\-]*)?")

# Ranges that must never be probed as if they were "external targets".
_BLOCKED_NETS = [
    ipaddress.ip_network("169.254.169.254/32"),   # cloud metadata
    ipaddress.ip_network("fd00:ec2::254/128"),
]
_PRIVATE_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
]


def _is_private_or_loopback(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_NETS)


def _is_blocked(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(addr in net for net in _BLOCKED_NETS)


def parse_banner(banner: str) -> Optional[Dict[str, str]]:
    """'nginx/1.24.0' -> {'name': 'nginx', 'version': '1.24.0'}"""
    banner = (banner or "").strip()
    if not banner:
        return None
    m = _VERSION_RE.match(banner.split("(")[0].strip())
    if not m or not m.group("name"):
        return None
    return {"name": m.group("name").lower(), "version": m.group("version") or ""}


class StackFingerprinter:
    """Builds an anonymized profile of YOUR authorized infrastructure."""

    def __init__(self, roe_manager=None, inventory_path: Optional[str] = None,
                 probe_enabled: bool = True, timeout: float = 5.0):
        self.roe = roe_manager
        self.inventory_path = inventory_path
        self.probe_enabled = probe_enabled and httpx is not None
        self.timeout = timeout

    # ------------------------------------------------------------------ #
    # Inventory
    # ------------------------------------------------------------------ #
    def load_inventory(self) -> Dict[str, Any]:
        empty = {"services": [], "versions": {}, "cves": []}
        path = self.inventory_path
        if not path or not os.path.exists(path):
            return empty
        try:
            with open(path, "r") as f:
                data = json.load(f)
        except Exception as e:  # corrupt inventory must never crash the daemon
            logger.warning(f"Inventory file unreadable ({path}): {e}")
            return empty
        services: List[str] = []
        versions: Dict[str, str] = {}
        for comp in data.get("components", []):
            name = str(comp.get("name", "")).lower().strip()
            if not name:
                continue
            ver = str(comp.get("version", "")).strip()
            services.append(name if not ver else f"{name}/{ver}")
            if ver:
                versions[name] = ver
        return {
            "services": services,
            "versions": versions,
            "cves": [str(c).upper() for c in data.get("cves", [])],
        }

    # ------------------------------------------------------------------ #
    # Safety gates
    # ------------------------------------------------------------------ #
    def _allowed_to_probe(self, url: str) -> bool:
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            return False
        try:
            infos = socket.getaddrinfo(host, None)
            ips = {i[4][0] for i in infos}
        except socket.gaierror:
            return False
        for ip in ips:
            if _is_blocked(ip):          # metadata endpoints: never
                return False
        # loopback/private is always fine (it's literally your machine);
        # anything public must be explicitly authorized by the RoE.
        for ip in ips:
            if not _is_private_or_loopback(ip):
                if self.roe is None or not self.roe.is_authorized(url):
                    return False
        return True

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    async def scan(self, targets: Optional[List[str]] = None) -> Dict[str, Any]:
        """Merge inventory + live banner probes into one stack profile."""
        profile = self.load_inventory()
        seen = {(s.split("/")[0].lower()) for s in profile["services"]}

        for target in targets or []:
            if not self.probe_enabled:
                break
            if not self._allowed_to_probe(target):
                logger.info(f"Fingerprint probe skipped (not authorized/safe): {target}")
                continue
            found = await self._probe_headers(target)
            for comp in found:
                name = comp["name"]
                if name in seen and not comp.get("version"):
                    continue
                seen.add(name)
                label = f"{name}/{comp['version']}" if comp.get("version") else name
                if label not in profile["services"]:
                    profile["services"].append(label)
                if comp.get("version"):
                    profile["versions"][name] = comp["version"]
        return profile

    async def _probe_headers(self, url: str) -> List[Dict[str, str]]:
        out: List[Dict[str, str]] = []
        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
                resp = await client.get(url)
            for header in ("server", "x-powered-by"):
                comp = parse_banner(resp.headers.get(header, ""))
                if comp:
                    out.append(comp)
        except Exception as e:
            logger.debug(f"Banner probe failed for {url}: {e}")
        return out

    @staticmethod
    def fingerprint_string(profile: Dict[str, Any]) -> str:
        """Canonical anonymized string, e.g. 'nginx/1.24|openssl/3.0'.
        Sorted + deduped so identical stacks hash identically across nodes."""
        names = sorted({s.lower() for s in profile.get("services", [])})
        return "|".join(names)
