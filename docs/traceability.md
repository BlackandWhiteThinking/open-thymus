# Original specification reconciliation

This record tracks the December 24 architecture without publishing private discussions, credentials, target inventories or external system findings.

| Original requirement | Status | Evidence / follow-up |
|---|---|---|
| Local, reusable, BatchBroker-independent engine | Implemented | CLI, standalone package and example |
| Typed, human-maintained Pathogen DSL | Implemented within fixed synthetic control vocabulary | model.py, adapters.py; no arbitrary input or external target probes |
| Prevention vs detection and per-class purple score | Implemented | engine.score; joint and multiplicative metrics distinct |
| Run correlation, unknown detection | Implemented | adapter tests and explicit evidence run ID |
| Hash-chained graph / embedded ledger | Partial | SQLite chain, deterministic projections; no external graph traversal, independent signed head or distributed verification |
| Vaccinator N-pass, K-build/T-day expiry, regression | Implemented for pinned fixed contracts | ledger.project; expiry resets streak |
| Per-build boosters triggered by code changes | Partial | full replay per run; automated changed-path selection not implemented |
| Isolated signed Antibody patch + no auto-merge | Implemented within fixture scope | antibody.propose, real SSH verification, pre/post control tests |
| Arbitrary application repair, TDD and full suite | Partial | synthetic suite tested; human-owned application test/patch adapters not implemented |
| Circuit states, recovery telemetry, no-model fallback | Implemented for detection provider failures | safety.CircuitBreaker; no external LLM integration or model token budgeting |
| Energy ledger and three stop flags | Implemented | count, elapsed time, model token count fixed at zero in deterministic mode |
| Separate signed independent safety kernel | Implemented as optional locally signed native binary | C source and CI; default Python process pinned by digest; no project release signing key supplied |
| Adapter abstraction and single manifest | Implemented for local contract/evidence adapters | HTTP and web are synthetic contract fixtures, not live adapters |
| Semgrep, Trivy, gosec, gRPC, GraphQL | Deferred | external owner CI evidence can be imported; no bundled scanner |
| CAOP integration | Partial | synthetic release/audit controls; no connection to deployed CAOP |
| GitHub Actions | Configured | CI runs unit tests, strict gate, demo, native kernel and license check |
| Licensing | Updated at project owner's direction | MITNC-1.1 pinned canonical v1.1 text, not MITNC-1.0 |
| Launch assets | Drafted | No social post or registry distribution performed |
| Performance and relative false-positive claims | Not claimed | no independent comparative benchmark |
