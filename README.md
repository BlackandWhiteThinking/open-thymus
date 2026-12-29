# OPEN-THYMUS

**Continuous defensive control verification. Security fixes should survive the next build.**

Public source • local-first • deterministic • MITNC-1.1

OPEN-THYMUS is a standalone, dependency-free Python engine for checking preventive controls, verifying correlated detection evidence, tracking expiring regression history, and proposing narrowly bounded, signed repairs for a synthetic canary. It is not a scanner or a certification of security.

## Run the demonstration

Python 3.10+ is sufficient; Git and OpenSSH are needed for signed repair proposals.

```sh
git clone https://github.com/BlackandWhiteThinking/open-thymus.git
cd open-thymus
PYTHONPATH=. python scripts/demo.py
python -m unittest discover -s tests -v
```

The verified demonstration produces:

```text
build 1 | baseline regression | blocked 75% | detected 100% | both 75% | tenant REGRESSED (0/3)
build 2 | verified control | blocked 100% | detected 100% | both 100% | tenant PENDING (1/3)
build 3 | verified control | blocked 100% | detected 100% | both 100% | tenant PENDING (2/3)
build 4 | verified control | blocked 100% | detected 100% | both 100% | tenant IMMUNE (3/3)
build 5 | reintroduced regression | blocked 75% | detected 100% | both 75% | tenant REGRESSED (0/3)
```

For an installed command, run `python -m pip install .` (requires a local setuptools build environment).

```sh
python -m thymus init --target ./sandbox/target.yaml
python -m thymus --manifest ./sandbox/target.yaml run --strict
python -m thymus --manifest ./sandbox/target.yaml report
python -m thymus --manifest ./sandbox/target.yaml verify
```

Use a dedicated `--ledger PATH` per target and policy. `run --strict` returns 1 for failed or unconfirmed required checks; operational errors return 2 and do not append a partial build.

## Architecture

```mermaid
flowchart TD
    A[CI build or local invocation] --> K[Safety kernel and resource ledger]
    K --> P[Pathogen: fixed typed control contracts]
    P --> T[Local fixtures or owner-supplied CI evidence]
    T --> D[Correlate prevention and detection with run ID]
    D --> L[Hash-chained SQLite event log]
    L --> V[Vaccinator: replay, streak, expiry, regression]
    V --> R[Report and strict gate]
    R --> B[Antibody: bounded tracked fixture repair]
    B --> H[Signed isolated branch and human review]
```

| Component | v0.1 implementation |
|---|---|
| Pathogen | Four fixed control families; prohibited and permitted counterparts |
| Detection | Exact run and probe correlation; PASS, FAIL, UNKNOWN |
| Thymus KG | Append-only SQLite event chain; state derived from verified events |
| Vaccinator | Pinned probe fingerprints; replay every run, three-pass default, expiry and regression |
| Energy ledger | Time and check limits, recorded runtime, zero model tokens |
| Safety kernel | Separate pinned Python process, optional independently signed native C executable |
| Circuit breaker | Closed/open/half-open recovery and deterministic UNKNOWN fallback for detection failures |
| Antibody | Signed repair proposal in a separate Git worktree; no merge |
| Adapter interface | Local library, HTTP/web contract fixtures, and owner-generated CI evidence |
| CAOP | Synthetic release-authority and audit controls; evidence adapter for future actual integration |

## Score and immunity

Report prevention and detection separately. The observed joint rate is the share of prohibited probes both prevented and detected. The original multiplicative **purple index** is also reported, but is not the joint rate. Missing telemetry never counts as detection.

A prohibited check becomes IMMUNE (a historical label, not a blanket guarantee) after the required consecutive prevented **and** detected outcomes. A permitted check must remain allowed. A failure marks REGRESSED; missing telemetry marks UNCONFIRMED; expiry marks STALE and resets the streak. The build and day limits are configurable. Results apply only to the checks and evidence actually run.

## Configuration and integrations

`target.yaml` uses JSON syntax (a valid YAML 1.2 subset); it does not accept executable YAML tags, arbitrary command strings, credentials, URLs, or paths outside its directory. See [examples/target.yaml](examples/target.yaml).

The HTTP/web adapters exercise in-process contract fixtures; they do not issue network requests. For a real service, your existing authorized CI suite can export evidence with an explicit unique run identifier:

```json
{"run_id":"ci-build-42","checks":{"tenant_isolation:deny":{"blocked":true,"detection":"PASS"}}}
```

Provide all eight decisions, using IDs from `thymus.model.probes()`. Set target type to `evidence`, point the fixture field to the evidence JSON, and run with `--run-id ci-build-42`. This validates evidence format and correlation, not the trustworthiness of the producer. A missing check halts the build.

## Signed repair proposal

On a clean checkout of this repository with the example's intentionally failing control, generate a local signing key **outside the repo**, then run:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/thymus-signing
python -m thymus boost --repo . --control tenant_isolation --signing-key ~/.ssh/thymus-signing
```

It confirms the failure, checks all other synthetic controls, changes only the selected fixture control in an isolated worktree, rechecks the full synthetic control suite, creates and verifies an SSH-signed commit, and leaves your main branch unchanged. It does not edit arbitrary application code or create/merge remote PRs. Review the suggested branch before any merge.

## Signed native safety kernel (optional)

```sh
cc -O2 -Wall -Wextra -Werror -o /tmp/thymus-kernel kernel/main.c
ssh-keygen -Y sign -f ~/.ssh/thymus-signing -n open-thymus-kernel /tmp/thymus-kernel
printf 'open-thymus-kernel %s\n' "$(cat ~/.ssh/thymus-signing.pub)" > /tmp/thymus-signers
export THYMUS_KERNEL_BINARY=/tmp/thymus-kernel
export THYMUS_KERNEL_SIGNATURE=/tmp/thymus-kernel.sig
export THYMUS_KERNEL_ALLOWED_SIGNERS=/tmp/thymus-signers
python -m thymus --manifest examples/target.yaml run
```

The native kernel signature must verify before each decision. Trust the signer independently; this is not a sandbox against a malicious host. The standard Python kernel verifies a pinned digest instead.

## Development and limits

See [requirements traceability](docs/traceability.md), [security model](SECURITY.md), and [launch checklist](docs/launch/checklist.md). No LLM, paid API, telemetry service, or SaaS account is required for the local demonstration; machine and CI costs may still apply. The native adapters, actual CAOP connector, external signed evidence/head anchoring, and generalized application repair need additional engineering and validation.

## License

[MIT + No Capture License (MITNC-1.1)](LICENSE). Source-available, not OSI open source. The license defines exclusions by conduct and includes safe harbors and cure provisions. See the exact text; no external blacklist or claim of legal enforceability is made here.

## v0.2: continuous learning and shared immunity

OPEN-THYMUS can now autonomously poll public threat-advisory metadata, maintain a
persistent learning ledger, generate and prioritize typed defensive control
recipes, independently revalidate a synthetic fleet, and export generic
recipes for authenticated cross-instance sharing.

```sh
python -m thymus learn --fleet examples/fleet.json --memory .thymus-fleet.sqlite --offline
python -m thymus watch --fleet examples/fleet.json --memory .thymus-fleet.sqlite --interval 3600
```

The second command runs continuously, polling the configured public sources;
the first is reproducible without a network. A GitHub Actions learning
workflow also runs on a six-hour schedule. See
[continuous learning](docs/continuous-learning.md) for configuration, signed
sharing, verification and explicit limits.
