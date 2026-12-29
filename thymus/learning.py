# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Autonomous, local-first defensive learning and fleet revalidation."""
import datetime as dt
import json
import re
from time import sleep
import subprocess
from pathlib import Path
from .adapters import LibraryAdapter, HttpContractAdapter, WebContractAdapter
from .intel import poll
from .ledger import Ledger, IntegrityError
from .model import Control, Probe, digest
from .safety import SafetyKernel

FIXES = {
    "authentication": "Require verified identity before the operation; preserve authorized access.",
    "tenant_isolation": "Enforce principal/resource tenant equality server-side; retain same-tenant access.",
    "release_authority": "Check an independently authorized reviewer before the operation.",
    "audit_required": "Require verified approval evidence and correlate the denial with monitoring.",
}
ADAPTERS = {"library": LibraryAdapter, "http": HttpContractAdapter, "web": WebContractAdapter}
CONTROL_NAMES = set(FIXES)
MAX_APPS, MAX_OPERATIONS, MAX_CHECKS = 20, 20, 320
SAFE_NAME = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")

def load_fleet(path):
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict) or set(data) != {"schema", "apps"} or data["schema"] != 1:
        raise ValueError("invalid fleet schema")
    apps = data["apps"]
    if not isinstance(apps, list) or not 1 <= len(apps) <= MAX_APPS:
        raise ValueError("invalid fleet size")
    names, count = set(), 0
    for app in apps:
        if set(app) != {"name", "adapter", "operations"} or not SAFE_NAME.fullmatch(app["name"]) or app["name"] in names or app["adapter"] not in ADAPTERS:
            raise ValueError("invalid or duplicate application")
        names.add(app["name"])
        ops = app["operations"]
        if not isinstance(ops, dict) or not 1 <= len(ops) <= MAX_OPERATIONS:
            raise ValueError("invalid operations")
        for name, op in ops.items():
            if not SAFE_NAME.fullmatch(name) or set(op) != {"controls", "monitoring", "telemetry_available"}:
                raise ValueError("invalid operation")
            controls = op["controls"]
            if not isinstance(controls, dict) or not controls or not set(controls) <= CONTROL_NAMES or any(type(v) is not bool for v in controls.values()):
                raise ValueError("invalid declared controls")
            if any(type(op[k]) is not bool for k in ("monitoring", "telemetry_available")):
                raise ValueError("invalid telemetry flags")
            count += len(controls)*2
    if count > MAX_CHECKS:
        raise ValueError("fleet exceeds hard check budget")
    return apps

def recipe(control):
    """Stable, transferable policy recipe. No payload, private app data or executable content."""
    body = {"schema": 1, "control": control, "variants": ["deny", "allow"], "mitigation": FIXES[control]}
    return {"recipe_id": digest(body), **body}

def project(events, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    intel, memory, observed, sources = {}, {}, {}, {}
    for event in events:
        if event.get("kind") != "fleet-learning-v1":
            raise IntegrityError("not a fleet-learning ledger")
        for row in event["new_advisories"]:
            intel[row["fingerprint"]] = row
        for r in event["new_recipes"]:
            memory[r["recipe_id"]] = r
        for name, status in event["sources"].items():
            previous = sources.get(name, {})
            sources[name] = {**status, "checked_at": event["at"], "last_success": event["at"] if status["status"] == "OK" else previous.get("last_success")}
        active = {(r["app"],r["operation"],r["recipe_id"]) for r in event["results"]}
        observed = {key:value for key,value in observed.items() if key in active}
        for result in event["results"]:
            key = (result["app"], result["operation"], result["recipe_id"])
            old = observed.get(key, {})
            fresh = old.get("at") and (dt.datetime.fromisoformat(event["at"])-dt.datetime.fromisoformat(old["at"])).total_seconds() < 30*86400
            streak = old.get("streak", 0) if fresh and old.get("config_hash") == result["config_hash"] else 0
            streak = streak+1 if result["outcome"] == "PASS" else 0
            observed[key] = {**result, "at": event["at"], "streak": streak, "status": "IMMUNE" if streak >= 3 else "PENDING" if streak else "REGRESSED" if result["outcome"] == "FAIL" else "UNCONFIRMED"}
    for result in observed.values():
        if (now-dt.datetime.fromisoformat(result["at"])).total_seconds() >= 30*86400:
            result["status"] = "STALE"
    for status in sources.values():
        status["freshness"] = "STALE" if not status.get("last_success") or (now-dt.datetime.fromisoformat(status["last_success"])).total_seconds() >= 86400 else "RECENT"
    return {"advisories": intel, "recipes": memory, "observations": list(observed.values()), "sources": sources}

def export_recipes(ledger_path):
    ledger = Ledger(ledger_path)
    try:
        # Rebuild from trusted templates, stripping all origin and local evidence.
        rows = project(ledger.events())["recipes"]
        return {"schema": 1, "recipes": [recipe(r["control"]) for r in sorted(rows.values(),key=lambda r:r["recipe_id"])]}
    finally:
        ledger.close()

def import_recipes(path, signature, signers):
    raw = Path(path).read_bytes()
    if len(raw)>65536:
        raise ValueError("recipe bundle exceeds size limit")
    subprocess.run(["ssh-keygen","-Y","verify","-f",str(signers),"-I","open-thymus-immunity","-n","open-thymus-immunity","-s",str(signature)],input=raw,capture_output=True,check=True,timeout=5)
    data = json.loads(raw)
    if set(data)!={"schema","recipes"} or data["schema"]!=1 or not isinstance(data["recipes"],list) or len(data["recipes"])>len(CONTROL_NAMES):
        raise ValueError("invalid recipe bundle")
    seen=set()
    for r in data["recipes"]:
        if r.get("control") not in CONTROL_NAMES or r!=recipe(r["control"]) or r["recipe_id"] in seen:
            raise ValueError("unrecognized or duplicate recipe")
        seen.add(r["recipe_id"])
    return data["recipes"]

def cycle(fleet_path, ledger_path, *, fixtures=None, offline=False, now=None, shared=None):
    apps = load_fleet(fleet_path)
    now = now or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        raise ValueError("timezone required")
    ledger = Ledger(ledger_path)
    try:
        events = ledger.events()
        state = project(events, now)
        if events and now < dt.datetime.fromisoformat(events[-1]["at"]):
            raise ValueError("clock reversal")
        advisories, source_status = ([], {}) if offline else poll(fixtures)
        new_advisories = {}
        for a in advisories:
            if a["fingerprint"] not in state["advisories"]:
                new_advisories[a["fingerprint"]] = a
        memory = dict(state["recipes"])
        new_recipes = {}
        def learn(control, reason):
            r = recipe(control)
            if r["recipe_id"] not in memory:
                r = {**r, "origin": reason}
                memory[r["recipe_id"]] = r
                new_recipes[r["recipe_id"]] = r
        if shared:
            for r in import_recipes(*shared):
                learn(r["control"], {"kind": "authenticated_shared_recipe", "fingerprint": r["recipe_id"]})
        # Advisory headlines create candidate general control checks, never CVE coverage claims.
        for a in new_advisories.values():
            for control in a["candidate_controls"]:
                learn(control, {"kind": "advisory_candidate", "fingerprint": a["fingerprint"]})
        results, executed = [], 0
        run_id = digest([len(events)+1, now.isoformat(), apps])
        kernel = SafetyKernel()
        # Previously failed/learned controls first; deterministic rotation among other controls.
        def order(app, op, controls):
            previous_failed = {x["control"] for x in state["observations"] if x["app"] == app and x["operation"] == op and x["outcome"] != "PASS"}
            offset = len(events) % len(CONTROL_NAMES)
            ring = sorted(CONTROL_NAMES)
            ring = ring[offset:] + ring[:offset]
            return sorted(controls, key=lambda c: (c not in previous_failed, recipe(c)["recipe_id"] not in memory, ring.index(c)))
        for app in apps:
            for operation, cfg in sorted(app["operations"].items()):
                adapter = ADAPTERS[app["adapter"]]({c: cfg["controls"].get(c, False) for c in CONTROL_NAMES}, cfg["monitoring"], cfg["telemetry_available"])
                for control in order(app["name"], operation, cfg["controls"]):
                    kernel.require(scope_violation=False, budget_exhausted=executed+2>MAX_CHECKS, integrity_failure=False)
                    r = recipe(control)
                    shared = r["recipe_id"] in memory
                    verdicts = {}
                    for kind in ("deny", "allow"):
                        probe = Probe(f"{r['recipe_id']}:{operation}:{kind}", Control(control), kind == "deny")
                        blocked = adapter.probe(probe, run_id)
                        prevention = "PASS" if blocked == probe.prohibited else "FAIL"
                        detection = adapter.check_detection(probe, run_id).value
                        verdicts[kind] = {"prevention": prevention, "detection": detection}
                        executed += 1
                    required = [verdicts["deny"]["prevention"], verdicts["allow"]["prevention"], verdicts["deny"]["detection"]]
                    outcome = "FAIL" if "FAIL" in required else "UNKNOWN" if "UNKNOWN" in required else "PASS"
                    if outcome != "PASS":
                        # Only generic control identifiers cross app boundaries.
                        learn(control, {"kind": "observed_control_gap"})
                    results.append({"app": app["name"], "operation": operation, "control": control, "recipe_id": r["recipe_id"], "shared_at_execution": shared, "config_hash": digest([app["adapter"], cfg]), "outcome": outcome, "variants": verdicts, "proposed_fix": FIXES[control] if outcome != "PASS" else None})
        row = {"build": len(events)+1, "kind": "fleet-learning-v1", "at": now.isoformat(), "run_id": run_id,
               "sources": source_status, "new_advisories": list(new_advisories.values()), "new_recipes": list(new_recipes.values()), "results": results, "checks": executed}
        ledger.append(row)
        derived = project(events+[row], now)
        active = {(r["app"],r["operation"],r["recipe_id"]) for r in results}
        derived["observations"] = [r for r in derived["observations"] if (r["app"],r["operation"],r["recipe_id"]) in active]
        return {"cycle": row["build"], "mode": "synthetic", "checks": executed, "new_advisories": len(new_advisories), "new_recipes": list(new_recipes.values()),
                "total_advisory_revisions": len(derived["advisories"]), "shared_recipes": list(derived["recipes"].values()), "sources": derived["sources"], "results": derived["observations"]}
    finally:
        ledger.close()

def watch(fleet_path, ledger_path, *, interval=3600, cycles=0, offline=False, shared=None):
    if interval < 60 or cycles < 0:
        raise ValueError("interval must be >=60 seconds; cycles must be nonnegative")
    i = 0
    while not cycles or i < cycles:
        print(json.dumps(cycle(fleet_path, ledger_path, offline=offline, shared=shared), sort_keys=True), flush=True)
        i += 1
        if not cycles or i < cycles:
            sleep(interval)
