"""
Rule-based remediation knowledge base.

Turns a breach observation (technique + stack fingerprint) into a concrete,
reviewable patch payload — no LLM required, fully deterministic and auditable.
Each rule targets one MITRE technique family and emits:

  - guidance text (what to change and why)
  - optional machine-applicable artifacts (nginx snippet, sysctl line, ...)

The orchestrator applies artifacts ONLY through PatchApplier, which is
dry-run by default and refuses anything outside config/patch_hooks.json.
"""

import hashlib
import json
import logging
import os
import re
import shlex
import subprocess
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- #
# Knowledge base: technique -> remediation
# --------------------------------------------------------------------------- #
REMEDIATIONS: Dict[str, Dict[str, Any]] = {
    "T1190": {  # Exploit Public-Facing Application
        "title": "Patch/harden exposed application",
        "guidance": [
            "Update the exposed component to the latest fixed version.",
            "Put a WAF/virtual-patch in front until the binary update ships.",
            "Remove or disable unused endpoints/features from the attack surface.",
        ],
        "match_stack": True,   # payload varies with fingerprinted components
    },
    "T1110": {  # Brute Force / credential access
        "title": "Harden authentication",
        "guidance": [
            "Enforce rate limiting on all auth endpoints.",
            "Require MFA; lock accounts after repeated failures.",
            "Check whether any account passwords appear in known-breach corpora.",
        ],
        "artifacts": {
            "nginx": (
                "# OPEN-THYMUS antibody: throttle auth endpoints\n"
                "limit_req_zone $binary_remote_addr zone=auth:10m rate=5r/m;\n"
                "location /login {\n    limit_req zone=auth burst=3 nodelay;\n}\n"
            )
        },
    },
    "T1595": {  # Active scanning / recon exposure
        "title": "Reduce banner & metadata exposure",
        "guidance": [
            "Suppress version tokens: server_tokens off; (nginx), hide Server/X-Powered-By.",
            "Block cloud-metadata access from web app processes (IMDSv2 + egress rules).",
            "Rate-limit and monitor 4xx-heavy sources at the edge.",
        ],
        "artifacts": {
            "nginx": (
                "# OPEN-THYMUS antibody: suppress info disclosure\n"
                "server_tokens off;\n"
                "more_clear_headers 'X-Powered-By';\n"
            )
        },
    },
    "T1195": {  # Supply chain compromise
        "title": "Lock down dependencies",
        "guidance": [
            "Pin all dependencies to hashes (lockfiles); regenerate from trusted registry mirrors.",
            "Audit newly added transitive deps against known typosquat campaigns.",
            "Sign builds and verify provenance (SLSA/attestations) before deploy.",
        ],
        "artifacts": {
            "generic": "pip install --require-hashes -r requirements.lock\n"
        },
    },
    "T1078": {  # Valid accounts / session issues
        "title": "Session & privilege hygiene",
        "guidance": [
            "Rotate secrets/tokens that traversed the affected path.",
            "Shorten session TTLs; bind sessions to device fingerprints where feasible.",
            "Review least-privilege grants for the compromised role.",
        ],
    },
    "default": {
        "title": "Generic containment",
        "guidance": [
            "Isolate the affected service, snapshot evidence, and escalate to your incident process.",
            "Re-run the breaching technique after remediation to confirm closure.",
        ],
    },
}

_COMPONENT_FIX_HINTS = {
    "openssl": "Upgrade openssl to the vendor-fixed release; restart TLS-terminating services.",
    "nginx": "Upgrade nginx; reload config only after validating with `nginx -t`.",
    "log4j-core": "Upgrade log4j to >=2.17.1 or set log4j2.formatMsgNoLookups=true.",
    "shiro": "Upgrade Apache Shiro past the remember-me deserialization CVE.",
    "php": "Upgrade PHP; disable expose_php and dangerous functions in php.ini.",
    "wordpress": "Update core/plugins/themes immediately; remove inactive plugins.",
}


class RemediationEngine:
    """Deterministic antibody generator: breach observation -> patch payload."""

    def generate(self, technique_id: str, stack_fingerprint: str,
                 evidence_summary: str = "") -> str:
        rule = REMEDIATIONS.get(technique_id, REMEDIATIONS["default"])
        lines = [
            f"# OPEN-THYMUS antibody :: {rule['title']}",
            f"# technique: {technique_id or 'unknown'}",
            f"# stack: {stack_fingerprint or 'unattributed'}",
            "",
        ]
        for i, g in enumerate(rule["guidance"], 1):
            lines.append(f"{i}. {g}")

        # Component-specific advice driven by the real fingerprint
        if rule.get("match_stack") and stack_fingerprint:
            comp_lines = []
            for comp in stack_fingerprint.split("|"):
                name = re.split(r"[/\s]", comp.strip().lower(), maxsplit=1)[0]
                hint = _COMPONENT_FIX_HINTS.get(name)
                if hint:
                    comp_lines.append(f"   [{comp}] {hint}")
            if comp_lines:
                lines += ["", "Component actions:"] + comp_lines

        artifact = None
        artifacts = rule.get("artifacts") or {}
        if stack_fingerprint:
            low = stack_fingerprint.lower()
            for key, val in artifacts.items():
                if key != "generic" and key in low:
                    artifact = val
                    break
        artifact = artifact or artifacts.get("generic")
        if artifact:
            lines += ["", "--- applicable artifact ---", artifact.rstrip()]

        if evidence_summary:
            lines += ["", f"# evidence-digest: "
                          f"{hashlib.sha256(evidence_summary.encode()).hexdigest()[:16]}"]
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Patch application (safe by construction)
# --------------------------------------------------------------------------- #
class PatchApplier:
    """
    Applies antibodies to YOUR infrastructure through explicit hooks only.

    config/patch_hooks.json:
      {"hooks": [
         {"id": "reload-waf", "match_technique": ["T1190","*"],
          "command": "/usr/local/bin/apply_waf_rule.sh"},
         {"id": "notify", "match_technique": ["*"],
          "command": "slack-notify --channel secops"}
      ]}

    Safety properties:
      * dry_run=True (default) logs what WOULD run and returns False.
      * No hook file => nothing is ever executed.
      * Commands are argv lists (shell=False) — no injection via payloads.
      * The antibody payload is passed on STDIN, never interpolated into
        the command line.
    """

    def __init__(self, hooks_path: str = "config/patch_hooks.json",
                 dry_run: Optional[bool] = None, timeout: float = 60.0):
        self.hooks_path = hooks_path
        if dry_run is None:
            dry_run = os.environ.get("OPEN_THYMUS_AUTO_APPLY", "0") != "1"
        self.dry_run = dry_run
        self.timeout = timeout

    def _load_hooks(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.hooks_path):
            return []
        try:
            with open(self.hooks_path) as f:
                return json.load(f).get("hooks", [])
        except Exception as e:
            logger.warning(f"patch_hooks.json unreadable: {e}")
            return []

    def matching_hooks(self, technique_id: str) -> List[Dict[str, Any]]:
        out = []
        for h in self._load_hooks():
            patterns = h.get("match_technique", ["*"])
            if "*" in patterns or technique_id in patterns:
                out.append(h)
        return out

    def apply(self, antibody) -> bool:
        """Run every matching hook with the payload on stdin.
        Returns True only if ALL matched hooks exited 0 (verified success)."""
        hooks = self.matching_hooks(getattr(antibody, "technique_id", ""))
        if not hooks:
            logger.info("No patch hooks configured/matched — antibody stored "
                        "for manual review (this is the safe default).")
            return False
        all_ok = True
        for hook in hooks:
            argv = shlex.split(hook["command"]) if isinstance(hook["command"], str) \
                else list(hook["command"])
            if self.dry_run:
                logger.info(f"[DRY-RUN] would execute hook '{hook.get('id')}': {argv}")
                continue
            try:
                proc = subprocess.run(
                    argv, input=antibody.patch_payload.encode(),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=self.timeout, shell=False, check=False,
                )
                if proc.returncode == 0:
                    logger.info(f"Hook '{hook.get('id')}' applied successfully.")
                else:
                    all_ok = False
                    logger.warning(f"Hook '{hook.get('id')}' failed rc={proc.returncode}: "
                                   f"{proc.stderr.decode(errors='replace')[:200]}")
            except Exception as e:
                all_ok = False
                logger.error(f"Hook '{hook.get('id')}' errored: {e}")
        return all_ok and not self.dry_run
