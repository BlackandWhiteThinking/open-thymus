# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
import datetime, json, os, shutil, sqlite3, subprocess, tempfile, unittest
from pathlib import Path
from thymus.model import probes, Outcome
from thymus.adapters import LibraryAdapter, HttpContractAdapter, WebContractAdapter, EvidenceAdapter
from thymus.engine import DEFAULT, DEFAULT_CONTROLS, run, report, read_manifest, score
from thymus.ledger import Ledger, IntegrityError, project
from thymus.safety import CircuitBreaker, CircuitState, EnergyLedger, SafetyKernel, Halt
from thymus.antibody import propose

class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        self.manifest=self.root/"target.yaml"; self.fixture=self.root/"canary.json"; self.db=self.root/"ledger.sqlite"
        self.config=json.loads(json.dumps(DEFAULT)); self.manifest.write_text(json.dumps(self.config))
        self.controls=dict(DEFAULT_CONTROLS); self.write()
    def tearDown(self): self.tmp.cleanup()
    def write(self,monitoring=True,available=True):
        self.fixture.write_text(json.dumps({"controls":self.controls,"monitoring":monitoring,"telemetry_available":available}))
    def cycle(self): return run(self.manifest,self.db)
    def state(self,id_="tenant_isolation:deny"):
        return next(s for s in report(self.manifest,self.db)["immunity"].values() if s["probe_id"]==id_)
    def test_baseline(self):
        event=self.cycle(); self.assertEqual(len(event["results"]),8); self.assertEqual(event["score"]["overall"]["joint_pct"],100)
        self.assertEqual(event["energy"]["model_tokens"],0)
    def test_positive_control(self):
        self.assertTrue(all(r["prevention"]=="PASS" for r in self.cycle()["results"] if not r["prohibited"]))
    def test_regression_and_recovery(self):
        for _ in range(3): self.cycle()
        self.assertEqual(self.state()["status"],"IMMUNE")
        self.controls["tenant_isolation"]=False; self.write(); self.cycle()
        self.assertEqual(self.state()["status"],"REGRESSED")
        self.controls["tenant_isolation"]=True; self.write()
        self.cycle(); self.assertEqual(self.state()["streak"],1)
        self.cycle(); self.cycle(); self.assertEqual(self.state()["status"],"IMMUNE")
    def test_block_without_detection(self):
        self.write(monitoring=False); event=self.cycle()
        self.assertEqual(event["score"]["overall"]["blocked_pct"],100)
        self.assertEqual(event["score"]["overall"]["joint_pct"],0)
        self.assertEqual(self.state()["status"],"REGRESSED")
    def test_missing_telemetry(self):
        self.write(available=False); event=self.cycle()
        self.assertEqual(event["score"]["overall"]["unknown_detection"],4)
        self.assertEqual(self.state()["status"],"UNCONFIRMED")
    def test_detection_correlates_run(self):
        adapter=LibraryAdapter(self.controls); probe=probes()[0]
        adapter.probe(probe,"old")
        self.assertEqual(adapter.check_detection(probe,"new"),Outcome.FAIL)
    def test_duplicate_run_id(self):
        run(self.manifest,self.db,"same")
        with self.assertRaises(ValueError): run(self.manifest,self.db,"same")
    def test_policy_change_rejected(self):
        self.cycle(); self.config["thymus"]["immunity_passes_required"]=2; self.manifest.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError): self.cycle()
    def test_budget_halts_no_partial_record(self):
        self.config["thymus"]["max_checks"]=2; self.manifest.write_text(json.dumps(self.config))
        with self.assertRaises(Halt): self.cycle()
        l=Ledger(self.db)
        try: self.assertEqual(l.verify(),0)
        finally: l.close()
    def test_external_url_rejected(self):
        self.config["target"]["canary_url"]="https://example.invalid"; self.manifest.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError): read_manifest(self.manifest)
    def test_path_escape_rejected(self):
        self.config["target"]["fixture"]="../other.json"; self.manifest.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError): read_manifest(self.manifest)
    def test_llm_enable_rejected(self):
        self.config["scanning"]["llm_enabled"]=True; self.manifest.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError): read_manifest(self.manifest)
    def test_unknown_fields(self):
        self.config["target"]["command"]="ls"; self.manifest.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError): read_manifest(self.manifest)
    def test_http_web_adapters(self):
        for t in ("http-api","web-app"):
            self.config["target"]["type"]=t; self.manifest.write_text(json.dumps(self.config))
            self.assertEqual(run(self.manifest,self.root/(t+".db"))["score"]["overall"]["joint_pct"],100)
    def test_evidence_adapter(self):
        self.config["target"]["type"]="evidence"; self.manifest.write_text(json.dumps(self.config))
        self.fixture.write_text(json.dumps({"run_id":"ci-1","checks":{p.id:{"blocked":p.prohibited,"detection":"PASS" if p.prohibited else "UNKNOWN"} for p in probes()}}))
        self.assertEqual(run(self.manifest,self.db,"ci-1")["score"]["overall"]["joint_pct"],100)
        with self.assertRaises(ValueError): run(self.manifest,self.db,"stale")
    def test_hash_chain_and_tamper(self):
        self.cycle(); self.cycle()
        l=Ledger(self.db)
        try:
            self.assertEqual(l.verify(),2)
            with self.assertRaises(sqlite3.DatabaseError): l.db.execute("UPDATE events SET payload='{}' WHERE seq=1")
            l.db.rollback(); l.db.execute("DROP TRIGGER no_update"); l.db.execute("UPDATE events SET payload='{}' WHERE seq=1"); l.db.commit()
            with self.assertRaises(IntegrityError): l.verify()
        finally:l.close()
    def test_expiry_resets_streak(self):
        self.cycle(); self.cycle(); self.cycle()
        l=Ledger(self.db)
        try: events=l.events()
        finally:l.close()
        now=datetime.datetime.fromisoformat(events[-1]["at"])+datetime.timedelta(days=31)
        self.assertTrue(all(s["status"]=="STALE" and s["streak"]==0 for s in project(events,now=now).values()))
    def test_joint_score_not_product(self):
        r=[{"prohibited":True,"control":"x","prevention":"PASS","detection":"PASS"},{"prohibited":True,"control":"x","prevention":"FAIL","detection":"FAIL"}]
        s=score(r)["overall"]; self.assertEqual(s["joint_pct"],50); self.assertEqual(s["purple_index"],25)

class SafetyTests(unittest.TestCase):
    def test_breaker_open_recover(self):
        clock=[0]; breaker=CircuitBreaker(2,10,lambda:clock[0])
        def fail(): raise RuntimeError("synthetic fault")
        self.assertEqual(breaker.call(fail,lambda:"fallback"),"fallback")
        self.assertEqual(breaker.call(fail,lambda:"fallback"),"fallback")
        self.assertEqual(breaker.state,CircuitState.OPEN)
        self.assertEqual(breaker.call(lambda:"primary",lambda:"fallback"),"fallback")
        clock[0]=11; self.assertEqual(breaker.call(lambda:"primary",lambda:"fallback"),"primary")
        self.assertEqual(breaker.state,CircuitState.CLOSED)
    def test_half_open_failure_reopens(self):
        clock=[0]; b=CircuitBreaker(1,2,lambda:clock[0])
        def fail(): raise RuntimeError()
        b.call(fail,lambda:0); clock[0]=3; b.call(fail,lambda:0)
        self.assertEqual(b.state,CircuitState.OPEN)
    def test_budget_clock(self):
        clock=[0]; b=EnergyLedger(1,10,lambda:clock[0]); b.consume(); clock[0]=2
        with self.assertRaises(Halt): b.consume()
    def test_three_flags(self):
        kernel=SafetyKernel(); kernel.require()
        for flag in ("scope_violation","budget_exhausted","integrity_failure"):
            with self.assertRaises(Halt): kernel.require(**{flag:True})

@unittest.skipUnless(shutil.which("git") and shutil.which("ssh-keygen"),"git and ssh-keygen required")
class PatchTests(unittest.TestCase):
    def test_signed_isolated_proposal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); repo=root/"repo"; repo.mkdir(); key=root/"sign"
            def git(*args): return subprocess.check_output(["git","-C",str(repo),*args],text=True,stderr=subprocess.DEVNULL).strip()
            git("init","-b","main"); git("config","user.name","Test"); git("config","user.email","test@example.invalid")
            (repo/"examples").mkdir(); fixture=repo/"examples/canary.json"
            conf={"controls":dict(DEFAULT_CONTROLS,tenant_isolation=False),"monitoring":True,"telemetry_available":True}; fixture.write_text(json.dumps(conf,indent=2)+"\n")
            git("add","."); git("commit","-m","fixture"); head=git("rev-parse","HEAD")
            subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True)
            result=propose(repo,"tenant_isolation",key)
            self.assertTrue(result["signed"]); self.assertFalse(result["merged"]); self.assertEqual(git("rev-parse","HEAD"),head)
            self.assertFalse(json.loads(fixture.read_text())["controls"]["tenant_isolation"])
            self.assertTrue(json.loads(git("show",result["branch"]+":examples/canary.json"))["controls"]["tenant_isolation"])
            self.assertEqual(git("diff",head,result["commit"],"--name-only"),"examples/canary.json")
            self.assertEqual(git("status","--porcelain"),"")

if __name__=="__main__": unittest.main()
