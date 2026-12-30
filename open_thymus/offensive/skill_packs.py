"""
Skill-pack loader for ARTEX variations.

Every ARTEX variation publishes capability packs under ``skills/<name>/``:
a SKILL.md describing the technique (scope, boundaries, steps), optional
reference.md, helper scripts and wordlists. These packs are real, current
offensive/recon techniques maintained by the ARTEX ecosystem — far richer
than a static threat feed alone.

This module:
  1. Locates the installed ARTEX source tree (config ``artex_root`` or
     auto-probed next to the binary / in ~/artex).
  2. Parses each SKILL.md front-matter + body into a Technique dict that the
     orchestrator can schedule exactly like threat-intel items.
  3. Falls back to a bundled mirror (data/artex_skills.json) when no local
     install is present, so technique *selection* still works offline; actual
     execution always requires the local binary + RoE hard-stop.

Techniques produced here carry:
  - mitre_id        : best-effort mapping (from tags/front-matter)
  - skill_pack      : pack name (passed to the variant-aware adapter)
  - category        : recon | web | mobile | desktop | binary | cloud | code | ai_app
  - consent_required: True — packs with destructive potential are gated by RoE
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_FRONT_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)


class SkillPackLoader:
    """Loads ARTEX skill packs as schedulable techniques."""

    def __init__(self, artex_root: Optional[str] = None,
                 mirror_path: str = "data/artex_skills.json"):
        self.artex_root = Path(artex_root) if artex_root else self._probe_root()
        self.mirror_path = Path(mirror_path)

    # ------------------------------------------------------------------ root
    @staticmethod
    def _probe_root() -> Optional[Path]:
        candidates = [
            Path(os.environ.get("ARTEX_ROOT", "")),
            Path.home() / "artex",
            Path("/opt/artex"),
            Path.cwd() / "artex",
        ]
        for c in candidates:
            try:
                if c and (c / "skills").is_dir():
                    return c
            except OSError:
                continue
        return None

    # ----------------------------------------------------------------- load
    def load(self) -> List[Dict[str, Any]]:
        """Return all available techniques: local packs first, mirror second."""
        techniques: List[Dict[str, Any]] = []
        seen = set()

        if self.artex_root is not None:
            techniques.extend(self._load_local(self.artex_root, seen))
            logger.info(f"Loaded {len(techniques)} skill packs from {self.artex_root}")

        if len(techniques) < 5:  # thin/absent local install -> use mirror
            techniques.extend(self._load_mirror(seen))

        return techniques

    def _load_local(self, root: Path, seen: set) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        skills_dir = root / "skills"
        if not skills_dir.is_dir():
            return out
        for pack in sorted(skills_dir.iterdir()):
            md = pack / "SKILL.md"
            if not md.is_file() or pack.name in seen:
                continue
            try:
                tech = self._parse_skill_md(pack.name, md.read_text(encoding="utf-8"))
            except Exception as e:  # malformed pack must never crash the cycle
                logger.warning(f"Skipping skill pack {pack.name}: {e}")
                continue
            tech["scripts"] = [str(p) for p in (pack / "scripts").glob("*")
                               if (pack / "scripts").is_dir()]
            tech["has_wordlist"] = any((pack / "wordlists").glob("*")) \
                if (pack / "wordlists").is_dir() else False
            out.append(tech)
            seen.add(pack.name)
        return out

    def _load_mirror(self, seen: set) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not self.mirror_path.is_file():
            logger.debug("No skill mirror present (data/artex_skills.json); skipping.")
            return out
        try:
            data = json.loads(self.mirror_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"Skill mirror unreadable: {e}")
            return out
        for entry in data:
            name = entry.get("skill_pack")
            if not name or name in seen:
                continue
            tech = {
                "mitre_id": entry.get("mitre_id", "T-TBD"),
                "skill_pack": name,
                "category": entry.get("category", "recon"),
                "title": entry.get("title", name),
                "summary": entry.get("summary", ""),
                "consent_required": entry.get("consent_required", True),
                "source": "mirror",
            }
            out.append(tech)
            seen.add(name)
        return out

    # --------------------------------------------------------------- parsing
    @staticmethod
    def _parse_skill_md(name: str, text: str) -> Dict[str, Any]:
        meta: Dict[str, str] = {}
        m = _FRONT_RE.match(text)
        body = text
        if m:
            body = text[m.end():]
            for line in m.group(1).splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip().lower()] = v.strip()

        title_m = re.search(r"^#\s+(.+)$", body, re.MULTILINE)
        tags = {t.strip().lower() for t in re.split(r"[,;]", meta.get("tags", "")) if t.strip()}

        return {
            "mitre_id": meta.get("mitre_id", f"T-SKILL-{name.upper()[:10]}"),
            "skill_pack": name,
            "category": SkillPackLoader._categorize(name, tags),
            "title": meta.get("name", title_m.group(1) if title_m else name),
            "summary": meta.get("description", body.strip().split("\n\n")[0][:400]),
            "consent_required": True,   # every pack passes the RoE gate anyway
            "source": "local",
        }

    @staticmethod
    def _categorize(name: str, tags: set) -> str:
        from .artex_variants import KNOWN_SKILL_PACKS
        for cat, packs in KNOWN_SKILL_PACKS.items():
            if name in packs:
                return cat
        for tag in ("recon", "web", "mobile", "binary", "cloud", "code"):
            if tag in tags:
                return tag
        return "recon"
