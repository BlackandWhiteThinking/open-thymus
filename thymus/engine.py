# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
from pathlib import Path
import json, datetime, uuid, time
from .model import probes, Result, Outcome, digest
from .adapters import LibraryAdapter,HttpContractAdapter,WebContractAdapter,EvidenceAdapter
from .ledger import Ledger, project
from .safety import EnergyLedger,SafetyKernel,Halt,CircuitBreaker

DEFAULT_CONTROLS={"tenant_isolation":True,"authentication":True,"release_authority":True,"audit_required":True}
DEFAULT={"target":{"name":"synthetic-canary","type":"library","fixture":"canary.json"},"thymus":{"immunity_passes_required":3,"immunity_decay_builds":10,"immunity_decay_days":30,"energy_budget_seconds":300,"max_checks":100},"scanning":{"llm_enabled":False}}

def read_manifest(path):
    # JSON is valid YAML 1.2; intentionally reject executable tags and non-JSON syntax.
    path=Path(path)
    data=json.loads(path.read_text())
    if set(data)!={"target","thymus","scanning"}: raise ValueError("unexpected manifest fields")
    t,p,s=data["target"],data["thymus"],data["scanning"]
    if set(t)-{"name","type","fixture"} or set(t)!={"name","type","fixture"}: raise ValueError("target must be a local fixture; URLs and credentials unsupported")
    if t["type"] not in ("library","http-api","web-app","evidence"): raise ValueError("unsupported adapter")
    if not isinstance(t["name"],str) or not t["name"]: raise ValueError("invalid target name")
    root=path.resolve().parent; fixture=(root/t["fixture"]).resolve()
    if not fixture.is_relative_to(root) or not fixture.is_file(): raise ValueError("fixture must stay inside manifest directory")
    if s!={"llm_enabled":False}: raise ValueError("only deterministic no-model mode supported")
    limits={"immunity_passes_required":100,"immunity_decay_builds":10000,"immunity_decay_days":3650,"energy_budget_seconds":3600,"max_checks":1000}
    if set(p)!=set(limits) or any(type(p[k]) is not int or not 1<=p[k]<=v for k,v in limits.items()): raise ValueError("invalid policy limits")
    return data,fixture

def adapter_for(data,fixture):
    t=data["target"]["type"]
    if t=="evidence": return EvidenceAdapter(fixture)
    conf=json.loads(fixture.read_text())
    if set(conf)!={"controls","monitoring","telemetry_available"}: raise ValueError("invalid fixture")
    return {"library":LibraryAdapter,"http-api":HttpContractAdapter,"web-app":WebContractAdapter}[t](**conf)

def score(results):
    groups={}
    for result in results:
        if result["prohibited"]: groups.setdefault(result["control"],[]).append(result)
    def metrics(rows):
        n=len(rows)
        if not n: return {"checks":0,"blocked_pct":None,"detected_pct":None,"joint_pct":None,"purple_index":None,"unknown_detection":0}
        b=sum(r["prevention"]=="PASS" for r in rows)
        d=sum(r["detection"]=="PASS" for r in rows)
        j=sum(r["prevention"]=="PASS" and r["detection"]=="PASS" for r in rows)
        u=sum(r["detection"]=="UNKNOWN" for r in rows)
        return {"checks":n,"blocked_pct":100*b/n,"detected_pct":100*d/n,"joint_pct":100*j/n,"purple_index":100*b*d/(n*n),"unknown_detection":u}
    return {"overall":metrics([r for rs in groups.values() for r in rs]),"classes":{k:metrics(v) for k,v in groups.items()}}

def run(manifest,ledger_path,run_id=None):
    data,fixture=read_manifest(manifest); p=data["thymus"]
    if run_id is None and data["target"]["type"]=="evidence": raise ValueError("evidence requires explicit current run-id")
    run_id=run_id or str(uuid.uuid4())
    adapter=adapter_for(data,fixture); ledger=Ledger(ledger_path)
    try:
        events=ledger.events()
        if any(e["run_id"]==run_id for e in events): raise ValueError("run ID already used")
        policy_id=digest({"target":data["target"]["name"],"type":data["target"]["type"],"policy":p})
        if events and events[0]["policy_id"]!=policy_id: raise ValueError("target or policy changed; start a new ledger")
        kernel=SafetyKernel(); energy=EnergyLedger(p["energy_budget_seconds"],p["max_checks"])
        results=[]; build=len(events)+1; breaker=CircuitBreaker()
        for probe in probes():
            kernel.require(budget_exhausted=energy.exhausted()); energy.consume(); start=time.monotonic()
            blocked=adapter.probe(probe,run_id)
            detection=breaker.call(lambda: adapter.check_detection(probe,run_id),lambda: Outcome.UNKNOWN)
            if time.monotonic()-energy.started>=energy.seconds: raise Halt("energy budget exceeded")
            results.append(Result(build,run_id,probe.id,probe.fingerprint,probe.control.value,probe.prohibited,"PASS" if blocked==probe.prohibited else "FAIL",detection.value,round((time.monotonic()-start)*1000,4)).as_dict())
        event={"build":build,"run_id":run_id,"policy_id":policy_id,"at":datetime.datetime.now(datetime.timezone.utc).isoformat(),"results":results,"energy":energy.snapshot(),"breaker":{"state":breaker.state.value,"telemetry":breaker.telemetry},"score":score(results)}
        ledger.append(event)
        return event
    finally: ledger.close()

def report(manifest,ledger_path):
    data,_=read_manifest(manifest); p=data["thymus"]; ledger=Ledger(ledger_path)
    try:
        events=ledger.events()
        if events and events[0]["policy_id"]!=digest({"target":data["target"]["name"],"type":data["target"]["type"],"policy":p}): raise ValueError("ledger policy mismatch")
        return {"builds":len(events),"latest":events[-1] if events else None,"immunity":project(events,passes=p["immunity_passes_required"],decay_builds=p["immunity_decay_builds"],decay_days=p["immunity_decay_days"])}
    finally: ledger.close()
