"""
Detection-pack feed: turns the ARTEX-global edition's detections/ tree into
ready-to-install defensive antibodies (Sigma rules, Suricata rules, MISP /
CSV indicators, ATT&CK navigator layer).

Rationale: one variant of ARTEX ships fully-formed detection content aimed at
AI-driven pentest agents themselves. Instead of only consuming it manually,
OPEN-THYMUS ingests these packs as baseline antibodies so every node's SIEM /
IDS gets them during the herd-immunity cycle — defense derived directly from
the offensive ecosystem.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_KIND_BY_EXT = {".yml": "sigma", ".yaml": "sigma", ".rules": "suricata",
                ".csv": "indicator-csv", ".json": "misp-or-navigator"}


class DetectionFeed:
    """Loads ARTEX detection packs from a local checkout or bundled mirror."""

    def __init__(self, detections_dir: Optional[str] = None):
        self.detections_dir = Path(detections_dir) if detections_dir else None

    def load_baseline_antibodies(self) -> List[Dict[str, Any]]:
        """
        Return antibody-shaped dicts (signature/kind/payload) for each rule file.
        These merge with herd-network antibodies at apply time; they are NOT
        signed by peers, so they are tagged trusted_source='artex-detections'.
        """
        out: List[Dict[str, Any]] = []
        if self.detections_dir is None or not self.detections_dir.is_dir():
            logger.debug("No local detections dir configured; baseline empty.")
            return out

        for path in sorted(self.detections_dir.rglob("*")):
            if not path.is_file():
                continue
            kind = _KIND_BY_EXT.get(path.suffix.lower())
            if kind is None:
                continue
            try:
                payload = path.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                logger.warning(f"Unreadable detection pack {path}: {e}")
                continue
            out.append({
                "vulnerability_signature": f"detection:{path.parent.name}/{path.name}",
                "kind": kind,
                "patch_payload": payload,
                "technique_id": self._guess_technique(path, kind),
                "trusted_source": "artex-detections",
                "confidence": 0.9,
            })
        logger.info(f"Ingested {len(out)} ARTEX detection packs as baseline antibodies")
        return out

    @staticmethod
    def _guess_technique(path: Path, kind: str) -> str:
        stem = path.stem.lower()
        if "user_agent" in stem or "enrich" in stem:
            return "T1595.001"          # active scanning: reconnaissance
        if "scan_velocity" in stem or "fanout" in stem:
            return "T1595"               # active scanning
        if "guard" in stem or "destructive" in stem:
            return "T1485"               # data destruction (hunting lead)
        if kind == "suricata":
            return "T1071"               # application-layer protocol
        return "T1000"                   # default: post-compromise tool
