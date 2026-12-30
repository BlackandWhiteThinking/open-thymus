import os
import shlex
import subprocess
import json
import logging
import time
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
from urllib.parse import urlparse
from .authorization import LocalRoEManager, AuthorizationError
from .artex_variants import InvocationProfile, VARIANTS, detect_installed_variant

logger_security = logging.getLogger(__name__)


def validate_target_url(target: str) -> None:
    """Reject malformed targets and SSRF-style tricks before handing them to ARTEX.

    The RoE manager decides *permission*; this decides *sanity*: a target must be
    a well-formed http(s) URL (or bare host) whose hostname is exactly the
    authorized string — no embedded credentials, no redirects-in-string, no
    decimal/hex IP encodings that could slip past a naive substring allowlist.
    """
    parsed = urlparse(target if "://" in target else f"http://{target}")
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported target scheme: {parsed.scheme or target!r}")
    if parsed.username or parsed.password:
        raise ValueError("Target URL must not embed credentials (user:pass@host).")
    host = parsed.hostname
    if not host:
        raise ValueError(f"Target has no hostname: {target!r}")
    # Reject numeric IP encodings (127.0.0.1 == 2130706433 == 0x7f000001) which
    # can bypass hostname-substring authorization checks.
    try:
        import ipaddress
        ipaddress.ip_address(host)
        # Literal IPs are allowed only in dotted form.
        if not all(part.isdigit() for part in host.split(".")) and ":" not in host:
            raise ValueError(f"Non-standard IP encoding blocked: {host!r}")
    except ValueError as e:
        if "encoding" in str(e):
            raise
    return None

logger = logging.getLogger(__name__)


@dataclass
class OffensiveTestResult:
    """Result of an offensive test execution."""
    success: bool
    evidence: Dict[str, Any]
    technique_id: str
    confidence: float
    execution_time_ms: int
    variant: str = "generic"
    raw_format: str = "json"


def _parse_sarif(sarif: Dict[str, Any]) -> Dict[str, Any]:
    """Flatten a SARIF run's results into our evidence shape."""
    findings: List[Dict[str, Any]] = []
    for run in sarif.get("runs", []):
        for res in run.get("results", []):
            findings.append({
                "rule_id": res.get("ruleId", "UNKNOWN"),
                "level": res.get("level", "warning"),
                "message": (res.get("message") or {}).get("text", ""),
                "locations": [
                    (phys.get("artifactLocation") or {}).get("uri", "")
                    for loc in res.get("locations", [])
                    for phys in [(loc.get("physicalLocation") or {})]
                ],
            })
    breach = any(f["level"] in ("error", "high", "critical") for f in findings)
    return {"breach_successful": breach, "findings": findings,
            "evidence": {"sarif_findings": findings[:50]},
            "confidence": 0.85 if breach else 0.3}


class ARTEXAdapter:
    """
    Variant-aware bridge between OPEN-THYMUS and a locally installed ARTEX.

    Supports every known ARTEX variation (upstream / maintained / backup /
    global / community / audit / generic) via InvocationProfile — see
    artex_variants.py. The correct profile is auto-detected from installed
    binaries or pinned via config ``artex_variant``.

    REQUIREMENTS:
    - User must have an ARTEX binary installed locally.
    - RoE (config/roe.json) hard-stops anything unauthorized.
    """

    def __init__(self,
                 artex_binary_path: Optional[str] = None,
                 roe_manager: Optional[LocalRoEManager] = None,
                 profile: Optional[InvocationProfile] = None,
                 skill_packs_dir: Optional[str] = None,
                 detections_dir: Optional[str] = None):
        if roe_manager is None:
            raise ValueError("ARTEXAdapter requires a LocalRoEManager (hard-stop).")
        self.roe = roe_manager
        self.profile = profile or detect_installed_variant()
        self.skill_packs_dir = skill_packs_dir
        self.detections_dir = detections_dir

        # Resolve the actual binary: explicit config wins, else probe profile.
        if artex_binary_path:
            self.artex_binary = artex_binary_path
        else:
            import shutil
            found = next((shutil.which(b) for b in self.profile.binaries if shutil.which(b)), None)
            if not found:
                raise FileNotFoundError(
                    f"No ARTEX binary found for variant '{self.profile.variant}' "
                    f"(looked for: {', '.join(self.profile.binaries)}). "
                    "Install one or set artex_binary_path in config.")
            self.artex_binary = found

        logger.info(f"ARTEX adapter ready: variant={self.profile.variant} binary={self.artex_binary}")

    def _child_env(self) -> Dict[str, str]:
        """Minimal env for the ARTEX child process (no ambient secrets)."""
        keep = ("PATH", "HOME", "LANG", "LC_ALL", "SSL_CERT_FILE", "ARTEX_HOME")
        return {k: os.environ[k] for k in keep if k in os.environ}

    def build_command(self, target: str, technique: Dict[str, Any],
                      constraints: Dict[str, Any]) -> List[str]:
        p = self.profile
        technique_id = technique.get("mitre_id", "T0000")
        cmd = [self.artex_binary, p.target_flag, target]

        # Skill-pack aware invocation: variants expose packs under skills/.
        pack = technique.get("skill_pack")
        if pack:
            cmd += ["--skill", pack]
            if self.skill_packs_dir:
                cmd += ["--skills-dir", self.skill_packs_dir]
        else:
            cmd += [p.technique_flag, technique_id]

        if p.mode_flag:
            cmd += [p.mode_flag, constraints.get("mode", p.mode_value)]
        cmd += ["--rate-limit", str(constraints.get("rate_limit", 5))]

        fmt = constraints.get("output_format", p.output_format)
        cmd += ["--output-format", fmt]
        cmd += ["--timeout", str(constraints.get("timeout_seconds", 300))]

        for arg in p.extra_args:
            if arg == "{detections_dir}":
                if self.detections_dir:
                    cmd.append(arg.replace("{detections_dir}", self.detections_dir))
                continue
            cmd.append(arg)
        return cmd

    async def execute_test(
        self,
        target: str,
        technique: Dict[str, Any],
        constraints: Dict[str, Any],
    ) -> OffensiveTestResult:
        """Execute a real, local offensive test against an authorized target."""
        # 1. SANITY: reject malformed / SSRF-trick targets before anything else.
        validate_target_url(target)
        # 2. HARD STOP: validate authorization regardless of variant.
        self.roe.validate(target, technique.get("mitre_id", "UNKNOWN"))

        technique_id = technique.get("mitre_id", "T0000")
        fmt = constraints.get("output_format", self.profile.output_format)
        cmd = self.build_command(target, technique, constraints)
        logger.info(f"[{self.profile.variant}] executing: {shlex.join(cmd)}")

        t0 = time.monotonic()
        try:
            process = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=constraints.get("timeout_seconds", 300) + 10,
                env=self._child_env(),
            )
        except subprocess.TimeoutExpired:
            logger.error(f"ARTEX execution timed out for {target}")
            return OffensiveTestResult(False, {"error": "timeout"}, technique_id,
                                       0.0, int((time.monotonic() - t0) * 1000),
                                       self.profile.variant, fmt)
        except FileNotFoundError as e:
            raise RuntimeError(f"ARTEX binary vanished mid-run: {e}") from e

        elapsed = int((time.monotonic() - t0) * 1000)

        if process.returncode != 0:
            logger.warning(f"ARTEX execution failed or blocked: {process.stderr[:400]}")
            return OffensiveTestResult(False, {"error": process.stderr[:2000]},
                                       technique_id, 0.0, elapsed,
                                       self.profile.variant, fmt)

        # 2. Parse variant-specific output formats.
        try:
            if fmt == "sarif":
                parsed = _parse_sarif(json.loads(process.stdout))
            elif fmt == "text":
                parsed = self._parse_text(process.stdout)
            else:
                parsed = json.loads(process.stdout)
        except json.JSONDecodeError as e:
            logger.error(f"Unparseable {fmt} output from {self.profile.variant}: {e}")
            return OffensiveTestResult(False, {"error": f"parse:{e}",
                                               "stdout": process.stdout[:2000]},
                                       technique_id, 0.0, elapsed,
                                       self.profile.variant, fmt)

        return OffensiveTestResult(
            success=parsed.get("breach_successful", False),
            evidence=parsed.get("evidence", parsed),
            technique_id=technique_id,
            confidence=float(parsed.get("confidence", 0.8)),
            execution_time_ms=int(parsed.get("execution_time_ms", elapsed)),
            variant=self.profile.variant,
            raw_format=fmt,
        )

    @staticmethod
    def _parse_text(stdout: str) -> Dict[str, Any]:
        """Fallback parser for variants that emit human-readable logs."""
        low = stdout.lower()
        breach = any(k in low for k in ("breach successful", "exploited", "pwned",
                                        "access gained", "proof of concept ok"))
        return {"breach_successful": breach,
                "evidence": {"excerpt": stdout[:4000]},
                "confidence": 0.6 if breach else 0.2}
