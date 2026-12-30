# Vendor / Ecosystem Evaluation Notes (2026-12)

Supply-chain triage of ARTEX-family and adjacent agent platforms.
Status legend: WIRED = usable via InvocationProfile, CANDIDATE = adapter planned, AVOID = do not depend on.

| Tool | Verdict | Why | How it enters OPEN-THYMUS |
| --- | --- | --- | --- |
| BaaRai/ARTEX | WIRED (community profile) | Dual graphs + approvals fit our RoE model; AGPL-3.0 — fine for private use, review before relicensing ours | `artex_variants.VARIANTS["community"]` |
| PentAGI (vxcontrol) | WIRED (bridge) | MIT + long-term memory; Docker-first so we bridge only when a CLI is present | `VARIANTS["pentagi"]`; its specialized-agent traces can be ingested as skill packs |
| Strix (usestrix) | WIRED (bridge, staging-only) | Apache-2.0, emits SARIF natively → `_parse_sarif` path; mutates state, never point at prod | `VARIANTS["strix"]`, output_format=sarif |
| Cairn | CANDIDATE | Fact/intent graph mirrors our herd-network design; AGPL; general-intelligence claims unproven | Graph-board reader as antibody source after independent review |
| CodeScan-Artex | CANDIDATE | Static source review could feed the immune memory with code-level signatures; AGPL | Planned read-only importer |
| RedAmon | CANDIDATE | Bidirectional MCP + human gates align with our approval flow; bundled deps need license audit | Planned MCP client |
| Shannon | HOLD | Explicit "do not run against production" + AGPL; useful later for authorized web/API sweeps | Not wired |
| artex-global | PARTIAL | Restrictive/inconsistent usage notices; we ingest ONLY its open detection rules (Sigma/Suricata), not its engine | `detection_feed.py` reads local rule trees |
| AegisLoop | HOLD | Korean-docs, Splunk dependency, untested claims | Not wired |
| ScopeSentry | HOLD | README requires separate license for commercial entities | Not wired; revisit asset-graph feed post-clarification |

## Rules applied
1. Never auto-install third-party binaries; adapters probe `PATH` only.
2. Anything AGPL or license-ambiguous stays OUT of distributed code; users opt in locally.
3. Every external executor passes through the same two gates as ARTEX:
   `validate_target_url()` sanity check, then RoE hard-stop.
4. Findings from external tools convert to Antibodies before entering herd sharing.
