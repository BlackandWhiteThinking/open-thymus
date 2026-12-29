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
2. **Herd Immunity** — pull antibodies discovered by every other node in the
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
- [ ] LLM-generated antibodies (local model integration for patch generation)
- [ ] Public herd-immunity registry (reference implementation + signing)
- [ ] Detection-rule export (Sigma / Snort / WAF rules)
- [ ] CI integration ("immune tests" run on every deploy)
- [ ] Narrative/perception-layer vectors (second-order failure simulation)

## License

MIT — see [LICENSE](LICENSE).
