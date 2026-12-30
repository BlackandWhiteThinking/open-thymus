"""
ARTEX variant registry.

The ARTEX ecosystem exists in several public "variations", each with its own
CLI surface, capability set and data formats. This module encodes every known
variant so OPEN-THYMUS can drive whichever one a user has installed — instead
of assuming a single fixed binary interface.

Variants:
  - upstream      : the original Autumn-27/ARTEX line (Go agent + server).
                    Capability packs live under skills/<name>/SKILL.md.
  - maintained    : RuoJi6/ARTEX — continued maintenance by an original repo
                    developer; same skill-pack layout.
  - backup        : Hinln/ARTEX — source backup pinned at v0.3.15 (AGPL-3.0),
                    preserves original commit history.
  - global        : jiwoochris/artex-global — "Global edition"; additionally
                    ships a detections/ tree (Sigma rules, Suricata rules,
                    MISP/CSV indicators, ATT&CK navigator layer) which we wire
                    in as DEFENSIVE antibodies (see detection_feed.py).
  - community     : BaaRai/ARTEX fork line (self-hosted, model-agnostic);
                    same skill-pack layout plus nuclei/bbot integrations.
  - audit         : failsafe-security/artex — audit-oriented autonomous
                    pentester variant; exploit-proof-first workflow.
  - generic       : any local artex-compatible binary (previous behaviour).

Each variant maps to an InvocationProfile describing how to actually run it:
executable name candidates, arg templates per mode, env passthrough, and the
expected output format. The adapter probes what is installed and selects the
matching profile automatically.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class InvocationProfile:
    """How to invoke one ARTEX variation."""
    variant: str
    binaries: List[str]                      # probed in order; first hit wins
    technique_flag: str = "--technique"
    target_flag: str = "--target"
    mode_flag: Optional[str] = "--mode"
    mode_value: str = "proof_of_concept"
    extra_args: List[str] = field(default_factory=list)
    output_format: str = "json"              # json | sarif | text
    skill_dir: Optional[str] = None          # relative dir holding SKILL.md packs
    detections_dir: Optional[str] = None     # relative dir holding detection packs
    license_note: str = ""


# Canonical catalogue of known ARTEX variations (public repos as of 2026-12).
VARIANTS: Dict[str, InvocationProfile] = {
    "upstream": InvocationProfile(
        variant="upstream",
        binaries=["artex"],
        skill_dir="skills",
        detections_dir=None,
        license_note="Original Autumn-27/ARTEX line.",
    ),
    "maintained": InvocationProfile(
        variant="maintained",
        binaries=["artex", "artex-maintained"],
        skill_dir="skills",
        license_note="RuoJi6/ARTEX (original-developer continuation).",
    ),
    "backup": InvocationProfile(
        variant="backup",
        binaries=["artex"],
        skill_dir="skills",
        license_note="Hinln/ARTEX v0.3.15 backup, AGPL-3.0.",
    ),
    "global": InvocationProfile(
        variant="global",
        binaries=["artex-global", "artex"],
        skill_dir="skills",
        detections_dir="detections",   # Sigma / Suricata / MISP packs
        extra_args=["--detections-dir", "{detections_dir}"],
        license_note="jiwoochris/artex-global.",
    ),
    "community": InvocationProfile(
        variant="community",
        binaries=["artex-community", "artex"],
        skill_dir="skills",
        extra_args=["--nuclei", "--bbot"],
        license_note="BaaRai/ARTEX community fork.",
    ),
    "audit": InvocationProfile(
        variant="audit",
        binaries=["artex-audit", "artex"],
        skill_dir="skills",
        mode_value="exploit_proof",
        output_format="sarif",
        license_note="failsafe-security/artex audit edition.",
    ),
    # --- Evaluated external platforms (supply-chain vetted 2026-12; see docs/VENDOR_NOTES.md) ---
    "pentagi": InvocationProfile(
        variant="pentagi",
        binaries=["pentagi", "pentagi-cli"],
        skill_dir=None,
        output_format="json",
        license_note="vxcontrol/pentagi (MIT source + usage agreement). Docker-first; CLI bridge only if installed.",
    ),
    "strix": InvocationProfile(
        variant="strix",
        binaries=["strix"],
        skill_dir=None,
        output_format="sarif",
        license_note="usestrix/strix (Apache-2.0). Actively mutates state — authorized lab/staging ONLY.",
    ),
    "generic": InvocationProfile(
        variant="generic",
        binaries=["artex"],
        license_note="Generic local artex-compatible binary.",
    ),
}

# Skill packs published across the variants (capability catalog mirror).
# These are attack/recon CAPABILITIES wired into technique selection; the
# orchestrator matches them against threat intel by tag so that a feed item
# like "api-recon" or "nuclei-scan" routes to the right local pack.
KNOWN_SKILL_PACKS: Dict[str, List[str]] = {
    "recon": ["api-recon", "api-security", "bbot-recon", "scopesentry", "homoglyph"],
    "web": ["nuclei-scan", "playwright-cli", "patch-diff", "third-party-code-review"],
    "mobile": ["android-device", "android-surface"],
    "desktop": ["electron-fuses"],
    "binary": ["binary-security-review", "ghidra", "edr-bypass-re"],
    "cloud": ["cloud-k8s-audit", "ad-network-audit"],
    "code": ["codeaudit", "gsc-sast", "greybox-source"],
    "ai_app": ["ai-app-security", "rea"],
    "evidence": ["finding-evidence"],
}

# Detection packs shipped by the global edition (defensive side).
DETECTION_PACKS: List[str] = [
    "sigma/artex_enrich_user_agent.yml",
    "sigma/artex_selfupdate_egress.yml",
    "sigma/artex_guard_audit_framing.yml",
    "sigma/artex_recording_proxy_ca.yml",
    "sigma/destructive_command_hunting.yml",
    "sigma/correlation/artex_enrich_scan_velocity.yml",
    "sigma/correlation/artex_enrich_fanout.yml",
    "sigma/correlation/artex_guard_block_burst.yml",
    "sigma/correlation/artex_guard_marker_then_destructive.yml",
    "suricata/artex.rules",
    "indicators/artex_indicators.csv",
    "indicators/artex_indicators.misp.json",
    "attack/artex_navigator_layer.json",
]


def detect_installed_variant(explicit: Optional[str] = None,
                             search_paths: Optional[List[str]] = None) -> InvocationProfile:
    """
    Pick the invocation profile for this machine.

    Priority:
      1. explicit variant name from config (artex_variant)
      2. first variant whose binary is found on PATH / search_paths
      3. 'generic' fallback (legacy behaviour)
    """
    if explicit and explicit not in ("auto", "", None):
        profile = VARIANTS.get(explicit)
        if profile is None:
            raise ValueError(f"Unknown artex_variant '{explicit}'. "
                             f"Known: {sorted(VARIANTS)}")
        return profile

    for name, profile in VARIANTS.items():
        if name == "generic":
            continue
        for binary in profile.binaries:
            if shutil.which(binary, path=_path_join(search_paths)) is not None:
                return profile
    return VARIANTS["generic"]


def _path_join(extra: Optional[List[str]]) -> Optional[str]:
    import os
    if not extra:
        return None
    return os.pathsep.join(extra)


def list_variants() -> List[Dict[str, str]]:
    """Human-readable variant catalog (for CLI `thymus variants`)."""
    return [
        {
            "variant": p.variant,
            "binaries": ",".join(p.binaries),
            "skill_dir": p.skill_dir or "-",
            "detections_dir": p.detections_dir or "-",
            "note": p.license_note,
        }
        for p in VARIANTS.values()
    ]
