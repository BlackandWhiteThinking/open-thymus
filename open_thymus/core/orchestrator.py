import asyncio
import hashlib
import json
import logging
import re
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime

from ..offensive.authorization import LocalRoEManager
from ..offensive.artex_adapter import ARTEXAdapter
from ..offensive.artex_variants import detect_installed_variant, VARIANTS
from ..offensive.skill_packs import SkillPackLoader
from ..offensive.detection_feed import DetectionFeed
from ..offensive.security_txt_scanner import SecurityTxtScanner
from ..immunity.antibody import Antibody
from ..immunity.herd_network import GlobalImmuneNetwork
from .memory import ImmuneMemory
from .intelligence import ThreatIntelligenceFeed
from .fingerprint import StackFingerprinter
from .remediation import RemediationEngine, PatchApplier

logger = logging.getLogger(__name__)

class OPENThymusOrchestrator:
    """
    The core OPEN-THYMUS adaptive immune system.
    
    Operates in three modes:
    1. LOCAL PREEMPTION: Aggressively attacks user's own infrastructure
    2. HERD IMMUNITY: Shares and receives defensive antibodies
    3. OPT-IN SWEEPING: Scans external systems with explicit consent
    """
    
    def __init__(self, config_path: str = "config/settings.json"):
        self._config_path = config_path
        self.config = self._load_config(config_path)
        self.roe_manager = LocalRoEManager(self.config.get("roe_file", "config/roe.json"))
        self.memory = ImmuneMemory()
        self.intelligence = ThreatIntelligenceFeed(self.config.get("intel_sources", []))
        self.herd_network = GlobalImmuneNetwork(self.config.get("herd_network", {}))
        
        # Initialize offensive adapter if enabled.
        # Variant-aware: auto-detects which ARTEX variation is installed
        # (upstream/maintained/backup/global/community/audit) or honors
        # config "artex_variant" to pin one explicitly.
        self.offensive_enabled = self.config.get("offensive_enabled", False)
        self.profile = detect_installed_variant(
            explicit=self.config.get("artex_variant"),
            search_paths=self.config.get("artex_search_paths"),
        )
        self.skill_loader = SkillPackLoader(
            artex_root=self.config.get("artex_root"),
            mirror_path=self.config.get("artex_skill_mirror", "data/artex_skills.json"),
        )
        self.detection_feed = DetectionFeed(
            detections_dir=self.config.get("artex_detections_dir")
            or (str(Path(self.config["artex_root"]) / "detections")
                if self.config.get("artex_root") else None)
        )
        if self.offensive_enabled:
            try:
                self.executor = ARTEXAdapter(
                    artex_binary_path=self.config.get("artex_binary_path"),
                    roe_manager=self.roe_manager,
                    profile=self.profile,
                    skill_packs_dir=self.config.get("artex_root"),
                    detections_dir=self.config.get("artex_detections_dir"),
                )
            except FileNotFoundError as e:
                logger.error(f"Offensive mode enabled but no ARTEX found: {e}")
                self.executor = None
        else:
            self.executor = None
            
        # Initialize security.txt scanner if enabled
        self.sweep_enabled = self.config.get("sweep_enabled", False)
        if self.sweep_enabled:
            self.sweeper = SecurityTxtScanner()
        else:
            self.sweeper = None

        # Learning loop subsystems (real, not placeholders):
        # fingerprinting -> vulnerability matching -> remediation -> hooks
        fp_cfg = self.config.get("fingerprint", {})
        self.fingerprinter = StackFingerprinter(
            roe_manager=self.roe_manager,
            inventory_path=fp_cfg.get("inventory_file", "config/inventory.json"),
            probe_enabled=fp_cfg.get("probe_enabled", True),
        )
        self.remediation = RemediationEngine()
        self.patcher = PatchApplier(
            hooks_path=self.config.get("patch_hooks_file", "config/patch_hooks.json"),
            dry_run=self.config.get("auto_apply_patches", None),
        )
        self._last_stack_profile: Dict[str, Any] = {"services": [], "versions": {}, "cves": []}
    
    def _load_config(self, config_path: str) -> dict:
        import json
        try:
            with open(config_path, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning(f"Config file {config_path} not found. Using defaults.")
            return {}
    
    async def run_preemptive_cycle(self, targets: List[str]):
        """
        MODE 1: LOCAL PREEMPTION
        Aggressively attack user's own infrastructure and auto-patch.
        """
        if not self.offensive_enabled or not self.executor:
            logger.error("Offensive mode not enabled. Set offensive_enabled=true in config.")
            return
        
        logger.info(f"Starting preemptive cycle against {len(targets)} targets")
        
        # Fetch latest threat intelligence
        threats = await self.intelligence.fetch_latest_threats()

        # Merge in every ARTEX variation's skill packs (api-recon, nuclei-scan,
        # ghidra, cloud-k8s-audit, ...). Dedup by mitre_id/skill_pack so the
        # same technique isn't run twice.
        seen_keys = {(t.get("mitre_id"), t.get("skill_pack")) for t in threats}
        try:
            pack_techniques = self.skill_loader.load()
        except Exception as e:
            logger.warning(f"Skill-pack loading failed (continuing with feed only): {e}")
            pack_techniques = []
        for pt in pack_techniques:
            key = (pt.get("mitre_id"), pt.get("skill_pack"))
            if key not in seen_keys:
                threats.append(pt)
                seen_keys.add(key)
        logger.info(f"Loaded {len(threats)} active techniques "
                    f"({len(pack_techniques)} from ARTEX skill packs, "
                    f"variant={self.profile.variant})")
        
        for target in targets:
            logger.info(f"Testing target: {target}")
            
            for threat in threats:
                # Execute real offensive test
                result = await self.executor.execute_test(
                    target=target,
                    technique=threat,
                    constraints=self.config.get("safety_constraints", {})
                )
                
                if result.success:
                    logger.warning(f"WEAKNESS FOUND: {threat.get('mitre_id')} breached {target}")
                    
                    # Store in local memory
                    await self.memory.store_weakness(
                        target=target,
                        technique_id=threat.get('mitre_id'),
                        evidence=result.evidence,
                        timestamp=datetime.now().isoformat()
                    )
                    
                    # Generate antibody (defensive patch)
                    antibody = await self._generate_antibody(target, threat, result)
                    
                    # Broadcast to herd network
                    await self.herd_network.broadcast_antibody(antibody)
                    
                    # Auto-apply patch locally
                    await self._apply_patch(target, antibody)
                else:
                    logger.info(f"Defense held: {threat.get('mitre_id')} failed against {target}")
        
        logger.info("Preemptive cycle complete")
    
    async def _generate_antibody(self, target: str, threat: Dict[str, Any], result) -> Antibody:
        """Generate a defensive antibody from a successful breach.

        Only shareable, anonymized signals go into the record — never raw
        evidence or identifying target data. The stack fingerprint is what
        lets OTHER nodes self-match ("is this me?") without learning who
        was breached. The patch payload itself comes from the deterministic
        RemediationEngine knowledge base (auditable, no LLM required).
        """
        fingerprint = threat.get("stack_fingerprint", "") or await self._fingerprint_stack(target)
        raw_id = str(threat.get("mitre_id", ""))
        cve_match = re.search(r"CVE-\d{4}-\d{4,7}", raw_id.upper())
        if cve_match:
            # KEV/CVE feed item: bind the antibody to the CVE id itself so
            # other nodes' inventory-CVE matching (tier 1) can fire.
            technique_id = cve_match.group(0)
            family_rule = "T1190"   # exploited public-facing app is the KEV default class
        else:
            technique_id = raw_id
            family_rule = raw_id
        evidence_summary = json.dumps(result.evidence, sort_keys=True, default=str)[:2000] \
            if getattr(result, "evidence", None) else ""
        patch_payload = self.remediation.generate(family_rule, fingerprint, evidence_summary)
        # Signature binds technique + anonymized stack — NOT the target name,
        # so publishing cannot leak which customer/system was breached.
        sig_seed = f"{technique_id}:{fingerprint}" if fingerprint else technique_id
        return Antibody(
            vulnerability_signature=f"{technique_id}:{hashlib.sha256(sig_seed.encode()).hexdigest()[:12]}",
            patch_payload=patch_payload,
            source_hash="local_generation",
            confidence=result.confidence,
            technique_id=technique_id,
            stack_fingerprint=fingerprint,
        )

    async def _fingerprint_stack(self, target: str) -> str:
        """Anonymized software profile of a target (e.g. 'nginx/1.24|openssl/3.0').

        Real implementation: merges the user-maintained inventory file with
        passive HTTP banner probing (RoE-gated inside StackFingerprinter).
        """
        try:
            profile = await self.fingerprinter.scan([target])
            return StackFingerprinter.fingerprint_string(profile)
        except Exception as e:
            logger.warning(f"Stack fingerprinting failed for {target}: {e}")
            return ""
    
    async def _apply_patch(self, target: str, antibody: Antibody):
        """Apply the defensive patch to the target via configured hooks.

        Safe by construction: dry-run unless auto_apply_patches=true AND
        explicit hooks exist in config/patch_hooks.json; payloads travel on
        stdin only (never interpolated into commands). Returns True only on
        verified hook success — that boolean feeds herd reputation.
        """
        logger.info(f"Applying patch to {target}: {antibody.vulnerability_signature}")
        try:
            applied = self.patcher.apply(antibody)
        except Exception as e:
            logger.error(f"Patch application errored: {e}")
            return False
        if applied:
            await self.memory.store_antibody({
                **antibody.to_dict(),
                "applied_to": hashlib.sha256(target.encode()).hexdigest()[:12],
                "applied_at": datetime.now().isoformat(),
                "verified": True,
            })
        return applied
    
    async def run_herd_immunity_cycle(self):
        """
        MODE 2: HERD IMMUNITY
        Receive antibodies from the global network and preemptively patch.

        This closes the collective-improvement loop:
          - retry any contributions queued while offline (flush_outbox)
          - pull reputation-ranked, signature-verified antibodies
          - apply matching fixes locally
          - report confirmations back so good fixes rise and bad ones die
        """
        logger.info("Starting herd immunity cycle")

        # Retry publishing anything we discovered while previously offline.
        await self.herd_network.flush_outbox()
        
        # Fetch latest antibodies from the network
        antibodies = await self.herd_network.fetch_latest_antibodies()

        # Merge ARTEX-global detection packs (Sigma/Suricata/MISP) as baseline
        # antibodies — defense content shipped by the offensive ecosystem.
        try:
            baseline = self.detection_feed.load_baseline_antibodies()
            have = {getattr(a, "vulnerability_signature", None) for a in antibodies}
            for b in baseline:
                if b["vulnerability_signature"] not in have:
                    antibodies.append(Antibody(
                        vulnerability_signature=b["vulnerability_signature"],
                        patch_payload=b["patch_payload"],
                        source_hash="artex-detections",
                        confidence=b["confidence"],
                        technique_id=b["technique_id"],
                        stack_fingerprint="",
                    ))
        except Exception as e:
            logger.warning(f"Detection-feed loading failed (herd-only): {e}")

        logger.info(f"Received {len(antibodies)} antibodies from herd network + ARTEX detections")
        
        # Check local stack against each antibody
        local_stack = await self._scan_local_stack()
        
        for antibody in antibodies:
            # Expose the antibody's anonymized stack fingerprint to the
            # matcher (tier 3) without leaking anything else about its origin.
            self._pending_antibody_fp = getattr(antibody, "stack_fingerprint", "") or ""
            if await self._is_vulnerable(local_stack, antibody.vulnerability_signature):
                logger.warning(f"VULNERABLE TO: {antibody.vulnerability_signature}")
                applied = await self._apply_patch("local", antibody)
                # Feedback INTO the swarm: did their fix actually work here?
                await self.herd_network.confirm_antibody(antibody, fixed=bool(applied))
            else:
                logger.info(f"Already immune to: {antibody.vulnerability_signature}")
        self._pending_antibody_fp = ""
        
        logger.info("Herd immunity cycle complete")
    
    async def _scan_local_stack(self) -> Dict[str, Any]:
        """Scan local infrastructure to build a stack profile.

        Real implementation: user-maintained inventory (authoritative) merged
        with passive banner probes of authorized targets. Result is cached on
        the orchestrator so matching stays consistent within one cycle.
        """
        try:
            targets = self.config.get("targets", []) or []
            if callable(targets):  # defensive against odd configs
                targets = []
            profile = await self.fingerprinter.scan(list(targets))
        except Exception as e:
            logger.warning(f"Local stack scan failed (inventory-only fallback): {e}")
            profile = self.fingerprinter.load_inventory()
        self._last_stack_profile = profile
        return profile
    
    async def _is_vulnerable(self, stack: Dict[str, Any], signature: str) -> bool:
        """Check if local stack matches an antibody's vulnerability signature.

        Three-tier match, cheapest first:
          1. Declared CVE hit — inventory lists a CVE and the signature
             embeds that CVE id.
          2. Exact signature hash — we previously breached ourselves with the
             same technique+stack combination (memory proves exposure).
          3. Technique + component overlap — signature's technique applies to
             us AND its stack_fingerprint components intersect ours; the
             antibody is then treated as applicable guidance.
        """
        services = [s.lower() for s in stack.get("services", [])]
        cves = set(stack.get("cves", []))
        comp_names = {re.split(r"[/\s]", s, maxsplit=1)[0] for s in services}

        # Tier 1: CVE-based signatures (registry feeds carry CVE ids)
        for cve in re.findall(r"CVE-\d{4}-\d{4,7}", signature.upper()):
            if cve in cves:
                return True
            # version-less inventory entry still counts as "possible match"
            # only when explicitly flagged vulnerable_cves elsewhere; skip.

        # Tier 2: our own immune memory — we were breached by this signature
        try:
            known = await self.memory.get_antibodies()
            if any(a.get("vulnerability_signature") == signature and not a.get("verified")
                   for a in known):
                return True
        except Exception:
            pass

        # Tier 3: technique + stack fingerprint overlap
        parts = signature.split(":")
        technique = parts[0].upper() if parts else ""
        cve_in_sig = re.search(r"CVE-\d{4}-\d{4,7}", technique)
        fp = getattr(self, "_pending_antibody_fp", "") or ""
        sig_comps = {re.split(r"[/\s]", c.strip().lower(), maxsplit=1)[0]
                     for c in fp.split("|") if c.strip()}
        comp_overlap = bool(sig_comps & comp_names)

        if cve_in_sig:
            # CVE-tagged antibody: applies when our fingerprint shares a
            # component with the reporting node (vendor/product match).
            return comp_overlap
        known_techniques = {"T1190", "T1110", "T1595", "T1195", "T1078"}
        try:
            known_techniques |= {t.get("mitre_id", "").upper()
                                 for t in self.skill_loader.load()}
        except Exception:
            pass
        if technique in known_techniques and fp:
            return comp_overlap
        # No fingerprint info at all: conservative false (don't spam patches)
        return False
    
    async def run_opt_in_sweep(self, domains: List[str]):
        """
        MODE 3: OPT-IN SWEEPING
        Scan external systems that have explicitly opted in via security.txt.
        """
        if not self.sweep_enabled or not self.sweeper:
            logger.error("Sweep mode not enabled. Set sweep_enabled=true in config.")
            return
        
        logger.info(f"Starting opt-in sweep of {len(domains)} domains")
        
        for domain in domains:
            # Check if domain has opted in via security.txt
            opt_in = await self.sweeper.check_opt_in(domain)
            
            if opt_in:
                logger.info(f"Domain {domain} has opted in. Running scan.")
                # Run defensive baseline checks against this consented domain.
                # Full offensive execution against external domains additionally
                # requires that domain to be present in config/roe.json, which is
                # enforced by LocalRoEManager.validate() inside ARTEXAdapter.
                await self.run_preemptive_cycle([domain])
            else:
                logger.info(f"Domain {domain} has not opted in. Skipping.")
        
        logger.info("Opt-in sweep complete")
    
    async def run_full_cycle(self, local_targets: List[str], external_domains: List[str] = None):
        """Run all three modes in sequence."""
        logger.info("=== OPEN-THYMUS FULL CYCLE START ===")
        
        # Mode 1: Attack and repair own infrastructure
        await self.run_preemptive_cycle(local_targets)
        
        # Mode 2: Receive and apply global immunity
        await self.run_herd_immunity_cycle()
        
        # Mode 3: Sweep opt-in external domains
        if external_domains:
            await self.run_opt_in_sweep(external_domains)
        
        logger.info("=== OPEN-THYMUS FULL CYCLE COMPLETE ===")

    # ------------------------------------------------------------------ #
    # Daemon support
    # ------------------------------------------------------------------ #
    def reload(self):
        """Re-read config and RoE from disk without restarting the process."""
        self.config = self._load_config(self._config_path)
        self.roe_manager = LocalRoEManager(
            self.config.get("roe_file", "config/roe.json"))
        if self.executor is not None:
            self.executor.roe = self.roe_manager
        self.intelligence = ThreatIntelligenceFeed(self.config.get("intel_sources", []))
        fp_cfg = self.config.get("fingerprint", {})
        self.fingerprinter = StackFingerprinter(
            roe_manager=self.roe_manager,
            inventory_path=fp_cfg.get("inventory_file", "config/inventory.json"),
            probe_enabled=fp_cfg.get("probe_enabled", True),
        )
        self.patcher = PatchApplier(
            hooks_path=self.config.get("patch_hooks_file", "config/patch_hooks.json"),
            dry_run=self.config.get("auto_apply_patches", None),
        )
        logger.info("Orchestrator reloaded config + RoE")
