# Continuous learning (v0.2.0)

## Operate

Run one cycle against the deliberately misconfigured example fleet:

```sh
python -m thymus learn --fleet examples/fleet.json --memory .thymus-fleet.sqlite --offline
python -m thymus --ledger .thymus-fleet.sqlite verify
```

Remove `--offline` to poll public advisory metadata. For a supervised, indefinitely running local process:

```sh
python -m thymus watch --fleet examples/fleet.json --memory .thymus-fleet.sqlite --interval 3600
```

Use `--cycles 2` for a finite run. Use a persistent disk and one writer per ledger; supervise/restart the process externally. The GitHub Actions workflow also polls every six hours and on manual dispatch, using a rolling cache of the public **synthetic** ledger; GitHub may delay schedules or evict caches. Do not treat that cache as durable or use it for private fleet evidence.

## Immune loop

1. Intake fixed public source URLs, parse bounded advisory metadata, assign content fingerprints, retain revisions and source freshness. No advisory content is executed, and no application information is sent to sources.
2. Classify headline matches as **candidate** policy families, not proof that a specific vulnerability is covered. Unmapped records remain in memory. Feed failures stay visible.
3. Create deterministic typed deny/allow control recipes from candidate advisories and locally observed gaps. Retest previously failed and learned controls first. Each explicitly declared operation in each application gets both prevention variants and correlated denial monitoring. Unknown telemetry does not pass.
4. Broadcast new generic recipe identifiers within the fleet; each application must independently demonstrate its own passes. Missing controls are not counted as passes. All tests are bounded in-process synthetic authorization contracts.
5. Report generic remediation recommendations and persist evidence in a hash-chained ledger. No production changes are automatic. The original separately signed fixture-only repair path is unchanged.
6. Three passing cycles with the same declared operation configuration establish the local `IMMUNE` label; it means **this specific contract passed**, not an unqualified security claim. Failures revoke the label immediately, unknowns reset the streak, and evidence becomes stale after 30 days. Removed operations stop contributing evidence.

## Separate instances: portable shared immunity

Export only generic recipes (no application names, local outcomes, private data or source text):

```sh
python -m thymus export-immunity --memory .thymus-fleet.sqlite > recipes.json
ssh-keygen -Y sign -f /path/to/owner-managed-key -n open-thymus-immunity recipes.json
```

Distribute the JSON and signature using the owner's approved channel. On the receiving machine, pin the trusted public key in an OpenSSH allowed-signers file under identity `open-thymus-immunity`. Then:

```sh
python -m thymus learn --fleet examples/fleet.json --memory receiver.sqlite --offline \
  --shared recipes.json recipes.json.sig /path/to/allowed-signers
```

The receiver verifies the signature and accepts only exact, local typed templates; imported recipes change prioritization, never establish a passing result. Use the same flags with `watch` for repeated imports from an owner-controlled bundle path. No key distribution, transport service, automatic trust of remote senders, or write access to production is included.

## Intelligence sources

| Source | Intake |
|---|---|
| CISA KEV | JSON vulnerability identifier, name, date |
| Microsoft Security Blog | RSS headline, identifier, date, link |
| Google Threat Intelligence | Publisher-linked RSS endpoint |
| Cisco Talos | RSS headline, identifier, date, link |
| Palo Alto Unit 42 | RSS headline, identifier, date, link |

Endpoints are fixed and redirects denied rather than silently widening trust. Live availability depends on the network and publisher; the workflow reports every failure. Fixture-based parsing is tested. RSS ingestion is not comprehensive threat intelligence; neither headline matches nor catalogs establish exploitability for a particular installed product. No OSV package matching, MSRC CVRF normalization, ATT&CK STIX mapping, or exploit execution is included in this release.

## ARTEX-inspired design

Independent implementation of discovery-to-evidence relationships (control recipes, advisory fingerprints, application operation observations), independent revalidation, and persistent feedback. The project does not include third-party ARTEX implementation, executors, offensive payloads or copied test libraries. The graph is represented as stable identifiers in the ledger, not a full graph database.

## Boundaries

The three examples are synthetic application contracts sharing existing in-process adapter logic, not three externally deployed applications. The baseline owner CI evidence adapter remains available for real application integration, but fleet learning currently does not consume that adapter automatically. This version has only four control families and a deterministic template generator; it does not generate arbitrary new families, discover unknown vulnerabilities, or continuously test every emerging attack. A failed source, unspecified control, or unsupported threat is a coverage gap. The ledger is locally tamper-evident, not an independently anchored authenticity proof. Signed cross-instance bundles authenticate the publisher but do not prove immunity.
