# OPEN-THYMUS

**An open-source, self-hosted adaptive immune system for cyber defense.**

When the cost of the most advanced cyber attacks falls toward $0 — when a script
kiddie with a commercial LLM can breach systems for less than $0.25 — the only
effective defense is to **attack and repair your own systems first**, before you
are targeted.

OPEN-THYMUS does exactly that. It continuously runs adversarial tests against
infrastructure **you own or are explicitly authorized to test**, learns from every
result, generates defensive "antibodies" (patches + detection rules), and shares
them with a global herd-immunity network so that every participating application
makes every other one more secure.

This project is free and open source. Its purpose is to give anyone, anywhere in
the world, the equivalent of a $5–15K/month continuous offensive-security service —
for $0.

> ⚠️ **Legal disclaimer**: Unauthorized access to computer systems is illegal in
> virtually every jurisdiction (e.g. the US CFAA). OPEN-THYMUS is **safe by
> default**: all offensive execution is blocked until you explicitly enable it AND
> create a local Rules of Engagement (`config/roe.json`) authorizing only targets
> you own or have written permission to test. You are responsible for how you use
> this software.

---

## Architecture

```
open_thymus/
├── core/
│   ├── orchestrator.py      # Three-mode immune loop (preempt / herd / sweep)
│   ├── memory.py            # Persistent immune memory (weaknesses + antibodies)
│   └── intelligence.py      # Threat-intel feeds (CISA KEV, MITRE ATT&CK)
├── offensive/
│   ├── authorization.py     # HARD-STOP RoE gatekeeper (blocks by default)
│   ├── artex_adapter.py     # Local ARTEX execution adapter (no cloud APIs)
│   └── security_txt_scanner.py  # RFC 9110 security.txt consent scanner
├── immunity/
│   ├── antibody.py          # Signed defensive patch dataclass
│   └── herd_network.py      # Global antibody registry client
├── config/                  # Example settings / RoE / security.txt
├── tests/
└── main.py                  # CLI entry point
```

### The three modes

1. **Local Preemption** — aggressively attack *your own* infrastructure with the
   latest known techniques, auto-generate an antibody on every successful breach,
   store it in immune memory, and apply the fix.
2. **Herd Immunity (collective improvement)** — every install that attacks its
   own systems feeds signed, anonymized fixes back into the swarm; each node
   pulls the reputation-ranked "latest and greatest" and gets stronger over time
   (see [The Feedback Loop](#the-feedback-loop))
   network and preemptively patch your stack against weaknesses you haven't
   found yet. Every new user makes the entire network stronger.
3. **Opt-In Sweeping** — scan external domains **only** if they publish a
   `security.txt` with `Automated-Testing: allowed` consent headers (and remain
   subject to the RoE gate).

### Why local models / local engines?

Cloud model APIs are tuned for liability avoidance; building an always-on red team
on them means fighting the safety filter instead of fighting your threat surface.
OPEN-THYMUS delegates actual execution to a locally installed engine (ARTEX or any
compatible binary) behind a strict authorization gate — no third party can refuse,
log, or throttle your defenses.

## Setup

```bash
pip install -r requirements.txt

# 1. Copy example configs
cp config/settings.example.json config/settings.json
cp config/roe.example.json config/roe.json

# 2. Edit config/roe.json — list ONLY targets you own or are authorized to test

# 3. (Optional) Install ARTEX locally and set artex_binary_path in settings.json
```

## Usage

```bash
python main.py --mode preemptive --targets your-domain.com,api.your-domain.com
python main.py --mode herd
python main.py --mode sweep --domains consented-domain.org
python main.py --mode full --targets your-domain.com --domains consented-domain.org
```

Run it as a nightly cron job to get a continuous "vulnerability & remediation"
cycle — the fight / get whooped / learn / improve loop, automated.

## Publishing your own consent (security.txt)

If you want to help secure the broader ecosystem and allow opt-in sweeping of
your domain, serve a `.well-known/security.txt` file modeled on
`config/security_txt.example.txt`, including:

```
Contact: mailto:security@example.com
Acknowledgments: https://example.com/hall-of-fame
Preferred-Languages: en
Canonical: https://example.com/.well-known/security.txt
Automated-Testing: allowed
Policy: https://example.com/security-policy.html
```

## Tests

```bash
pytest
```

## Roadmap

- [x] V1 skeleton: three-mode orchestrator, RoE hard-stop, local ARTEX adapter,
      security.txt consent scanner, immune memory, herd-network client
- [x] Always-on daemon mode (scheduler, backoff/jitter, SIGHUP RoE reload, systemd unit)
- [x] Closed learning loop: real stack fingerprinting (inventory + RoE-gated banner
      probes), 3-tier vulnerability matching, deterministic remediation knowledge
      base, verified hook-based patch application (`auto_apply_patches` opt-in)
- [ ] LLM-generated antibodies (optional upgrade on top of the rule KB)
- [x] Herd-network client: Ed25519-signed antibodies, signature verification,
      reputation ranking, confirmation feedback, offline outbox/inbox
- [x] Public herd-immunity registry server (`registry/` — FastAPI + SQLite)
- [ ] Detection-rule export (Sigma / Snort / WAF rules)
- [ ] CI integration ("immune tests" run on every deploy)
- [ ] Packaging: `pip install open-thymus` with CLI entrypoint
- [ ] Narrative/perception-layer vectors (second-order failure simulation)

## Running the registry (global network hub)

The reference registry lives in `registry/` and speaks exactly the API that
`open_thymus.imunity.herd_network.GlobalImmuneNetwork` expects:

| Endpoint | Purpose |
|---|---|
| `POST /antibodies` | Publish a signed antibody (403 on bad signature, dedup by content hash) |
| `GET /antibodies?limit=&technique=&stack=` | Reputation-ranked feed (`confidence * (1+confirmed_by)`) |
| `POST /confirmations` | Signed "this fix worked for me" vote — counted once per node |
| `POST /antibodies/{hash}/report` | Flag a bad/poisoned antibody; quorum of 3 quarantines it |
| `GET /stats`, `GET /healthz` | Ops |

**Local / bare metal:**

```bash
pip install -r requirements.txt
uvicorn registry.app:app --host 0.0.0.0 --port 8080
```

**Docker:**

```bash
docker compose -f registry/docker-compose.yml up -d --build
```

Config via env vars: `THYMUS_REGISTRY_DB` (SQLite path), `THYMUS_REGISTRY_MAX_BODY`,
`THYMUS_REGISTRY_RATE_LIMIT` (per minute/key), `THYMUS_REGISTRY_REPORT_QUORUM`,
`THYMUS_REGISTRY_MIN_CONFIDENCE`.

Then point your nodes at it in `config/settings.json`:

```json
{ "herd_network": { "registry_url": "http://your-host:8080", "telemetry_enabled": true } }
```

Trust model: the registry never needs your private key — antibodies are verified
against the contributor's own Ed25519 key, node_id↔key bindings prevent
impersonation, confirmations are single-count per node and signature-checked,
and quarantine requires a quorum of distinct reporting keys. Run it behind TLS
(any reverse proxy) in production; the client transport is plain HTTPS JSON so
swapping to IPFS/libp2p later touches only `herd_network.py`.

## License

MIT — see [LICENSE](LICENSE).


---

## The Feedback Loop

*"Each person that installs it and begins attacking their own systems with the
latest and greatest attacks feeds back into our code and makes it even better."*

That loop is now implemented in `immunity/`:

```
 your node                          global herd registry
 ─────────                          ────────────────────
 breach your own system              rank antibodies by
        │                            reputation (confirmed_by)
        ▼                                   ▲
 generate Antibody ── sign (Ed25519) ──► publish SIGNED antibody
 (technique id +                          (technique + anonymized
  stack fingerprint)                       stack fingerprint only)
        │                                   │
 apply patch locally ◄── pull ◄─────────────┘  other nodes preemptively
        │                                    patch themselves
        ▼
 POST confirmation: "their fix worked on my stack"  ──► good fixes rise,
                                                       bad ones get ignored
```

Key properties:

- **Opt-in contribution.** `herd_network.telemetry_enabled` defaults to
  `false`. With it off, discoveries are still *signed* and queued to a local
  outbox (`data/herd_outbox.jsonl`) — nothing leaves the machine until you say so.
- **Nothing sensitive is ever shared.** Antibodies carry MITRE technique IDs,
  remediation text, and an anonymized stack fingerprint — never target names,
  raw evidence, or exploit payloads against third parties.
- **Tamper-proof attribution.** Each install generates its own Ed25519 keypair
  (`data/node_identity.json`). Every antibody is signed; nodes drop anything
  whose signature doesn't verify. Reputation is tied to keys, making poisoning
  of the feed expensive and attributable.
- **Survival of the fittest fixes.** When a node applies a peer's antibody and
  verifies it fixed the weakness, it posts a confirmation. Ranking is
  `confidence × (1 + confirmed_by)` — a modestly-confident fix proven across
  many real environments outranks a self-hyped one. This is how "the latest and
  greatest" emerges from the swarm rather than from any single vendor.
- **Works offline / air-gapped.** Unreachable registry → contributions queue in
  the outbox and flush on the next cycle; a curated `inbox.jsonl` (e.g. a seed
  feed you distribute via git/IPFS) merges in alongside registry results.

Tests covering the loop: `tests/test_integration.py::test_broadcast_disabled_keeps_data_local`,
`::test_fetch_verifies_signatures_and_ranks`, `::test_reputation_prefers_confirmed_fixes`.

## ARTEX variation wiring (offensive engine)

OPEN-THYMUS drives **every known public ARTEX variation**, not just one binary interface:

| Variant | Source | Wired capabilities |
|---|---|---|
| `upstream` | Autumn-27/ARTEX line | skill packs (`skills/*/SKILL.md`) |
| `maintained` | RuoJi6/ARTEX (original-dev continuation) | skill packs |
| `backup` | Hinln/ARTEX v0.3.15 (AGPL-3.0) | skill packs |
| `global` | jiwoochris/artex-global | skill packs **+ detections tree** (Sigma, Suricata, MISP/CSV indicators, ATT&CK navigator layer → auto-ingested as baseline antibodies) |
| `community` | BaaRai/ARTEX fork line | skill packs + nuclei/bbot flags |
| `audit` | failsafe-security/artex | exploit-proof mode, SARIF output parsing |
| `generic` | any artex-compatible binary | legacy CLI contract |

- `open_thymus/offensive/artex_variants.py` — variant catalog & auto-detection (probe installed binaries, or pin via `artex_variant` in config; `"auto"` = probe).
- `open_thymus/offensive/skill_packs.py` — parses each variant's `skills/<name>/SKILL.md` into schedulable techniques (23 packs mirrored in `data/artex_skills.json`: api-recon, nuclei-scan, ghidra, edr-bypass-re, cloud-k8s-audit, ai-app-security, homoglyph, electron-fuses, …), merged with threat-intel feeds per cycle.
- `open_thymus/offensive/detection_feed.py` — converts the global edition's detection rules into herd-network-ready antibodies.
- `open_thymus/offensive/artex_adapter.py` — variant-aware command building + JSON/SARIF/text output parsing. **RoE hard-stop applies to every variant.**

## Always-on mode (continuous purple team)

```bash
python main.py --mode daemon --targets @config/targets.txt --interval 21600
```

The daemon runs the full cycle (preempt → herd immunity → opt-in sweep) forever,
with exponential backoff on failures (5-minute floor), jittered scheduling,
`SIGHUP` to hot-reload config/RoE (`systemctl reload open-thymus`), and clean
shutdown on `SIGTERM`. A hardened systemd unit is provided at
`config/open-thymus.service` (no-new-privileges, sandboxed paths, resource caps).
