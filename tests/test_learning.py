# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
import datetime as dt
import json
from pathlib import Path
import tempfile
import subprocess
import shutil
import unittest
from unittest.mock import patch
from thymus.intel import parse, poll, MAX_BYTES
from thymus.learning import cycle, load_fleet, project, watch, export_recipes
from thymus.ledger import Ledger, IntegrityError

ROOT = Path(__file__).resolve().parents[1]
RSS = b'<rss><channel><item><title>Authentication advisory example</title><guid>fixture-1</guid><link>https://example.com/advisory</link></item></channel></rss>'

class LearningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.fleet = Path(self.temp.name)/"fleet.json"
        self.path = Path(self.temp.name)/"memory.sqlite"
        self.config = json.loads((ROOT/"examples/fleet.json").read_text())
        self.save()
        self.now = dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
    def save(self):
        self.fleet.write_text(json.dumps(self.config))
    def tick(self, **kwargs):
        self.now += dt.timedelta(hours=1)
        return cycle(self.fleet,self.path,now=self.now,**kwargs)
    def test_shared_gap_and_local_verification(self):
        report = self.tick(offline=True)
        auth = [r for r in report["results"] if r["control"]=="authentication"]
        self.assertEqual([r["outcome"] for r in auth], ["FAIL","FAIL","PASS","PASS"])
        self.assertFalse(auth[0]["shared_at_execution"])
        self.assertTrue(all(r["shared_at_execution"] for r in auth[1:]))
        self.assertEqual(len({r["recipe_id"] for r in auth}),1)
        self.assertEqual(len(report["new_recipes"]),1)
        self.assertNotIn("billing", json.dumps(report["shared_recipes"]))
        self.assertTrue(auth[1]["proposed_fix"])
    def test_fix_and_regression(self):
        self.tick(offline=True)
        for app in self.config["apps"][:2]:
            next(iter(app["operations"].values()))["controls"]["authentication"] = True
        self.save()
        for _ in range(3):
            r=self.tick(offline=True)
        self.assertTrue(all(x["status"]=="IMMUNE" for x in r["results"]))
        self.config["apps"][1]["operations"]["publish"]["controls"]["authentication"]=False
        self.save()
        r=self.tick(offline=True)
        self.assertEqual(next(x["status"] for x in r["results"] if x["app"]=="marketplace" and x["control"]=="authentication"),"REGRESSED")
    def test_unknown_telemetry_cannot_pass(self):
        self.config["apps"][2]["operations"]["read"]["telemetry_available"]=False
        self.save()
        r=self.tick(offline=True)
        self.assertEqual(next(x["status"] for x in r["results"] if x["operation"]=="read"),"UNCONFIRMED")
    def test_ingestion_revisions_dedup_and_candidates(self):
        one=self.tick(fixtures={"microsoft-security":RSS})
        two=self.tick(fixtures={"microsoft-security":RSS})
        three=self.tick(fixtures={"microsoft-security":RSS.replace(b"example",b"updated")})
        self.assertEqual((one["new_advisories"],two["new_advisories"],three["new_advisories"]),(1,0,1))
        self.assertEqual(three["total_advisory_revisions"],2)
        self.assertEqual(one["new_recipes"][0]["origin"]["kind"],"advisory_candidate")
    def test_unmapped_is_not_coverage(self):
        report=self.tick(fixtures={"microsoft-security":RSS.replace(b"Authentication",b"Unrelated")})
        self.assertEqual(report["new_advisories"],1)
        self.assertEqual(report["new_recipes"][0]["origin"]["kind"],"observed_control_gap")
    def test_outage_preserves_last_success(self):
        r=self.tick(fixtures={"microsoft-security":RSS})
        last=r["sources"]["microsoft-security"]["last_success"]
        r=self.tick(fixtures={"microsoft-security":b"bad"})
        self.assertEqual(r["sources"]["microsoft-security"]["status"],"UNAVAILABLE")
        self.assertEqual(r["sources"]["microsoft-security"]["last_success"],last)
    def test_expired_evidence(self):
        for _ in range(3): self.tick(offline=True)
        ledger=Ledger(self.path)
        try: result=project(ledger.events(),self.now+dt.timedelta(days=31))
        finally: ledger.close()
        self.assertTrue(all(x["status"]=="STALE" for x in result["observations"]))
    def test_strict_manifest(self):
        self.config["apps"][0]["target_url"]="https://example.com"
        self.save()
        with self.assertRaises(ValueError): load_fleet(self.fleet)
    def test_unknown_source(self):
        _, status=poll({"arbitrary":RSS})
        self.assertEqual(status["arbitrary"]["status"],"UNAVAILABLE")
    def test_xml_rejected(self):
        with self.assertRaises(ValueError): parse("microsoft-security","rss",b'<!DOCTYPE rss [<!ENTITY x "a">]><rss/>')
    def test_oversize_rejected(self):
        with self.assertRaises(ValueError): parse("microsoft-security","rss",b"a"*(MAX_BYTES+1))
    def test_kev(self):
        raw=json.dumps({"vulnerabilities":[{"cveID":"CVE-2025-1234","vulnerabilityName":"Authentication issue","dateAdded":"2025-01-01"}]}).encode()
        row=parse("cisa-kev","kev",raw)[0]
        self.assertEqual(row["id"],"CVE-2025-1234")
        self.assertEqual(row["candidate_controls"],["authentication"])
    def test_watch_repeats(self):
        with patch("thymus.learning.sleep") as sleep, patch("builtins.print"):
            watch(self.fleet,self.path,interval=60,cycles=2,offline=True)
        sleep.assert_called_once_with(60)
        ledger=Ledger(self.path)
        try: self.assertEqual(ledger.verify(),2)
        finally: ledger.close()
    def test_clock_reversal(self):
        self.tick(offline=True)
        with self.assertRaises(ValueError): cycle(self.fleet,self.path,offline=True,now=self.now-dt.timedelta(hours=1))
    def test_ledger_tampering(self):
        self.tick(offline=True)
        ledger=Ledger(self.path)
        ledger.db.execute("DROP TRIGGER no_update")
        ledger.db.execute("UPDATE events SET hash='bad'")
        ledger.db.commit();ledger.close()
        with self.assertRaises(IntegrityError): self.tick(offline=True)

    @unittest.skipUnless(shutil.which("ssh-keygen"),"SSH signing unavailable")
    def test_signed_cross_instance_transfer(self):
        self.tick(offline=True)
        bundle=Path(self.temp.name)/"bundle.json"
        bundle.write_text(json.dumps(export_recipes(self.path)))
        key=Path(self.temp.name)/"key"
        subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True)
        subprocess.run(["ssh-keygen","-Y","sign","-f",str(key),"-n","open-thymus-immunity",str(bundle)],check=True,capture_output=True)
        signers=Path(self.temp.name)/"signers"
        signers.write_text("open-thymus-immunity "+Path(str(key)+".pub").read_text())
        shared=(bundle,Path(str(bundle)+".sig"),signers)
        self.config["apps"]=self.config["apps"][2:]
        self.save()
        other=Path(self.temp.name)/"remote.sqlite"
        result=cycle(self.fleet,other,offline=True,shared=shared,now=self.now)
        self.assertTrue(all(r["shared_at_execution"] for r in result["results"] if r["control"]=="authentication"))
        self.assertEqual(result["new_recipes"][0]["origin"]["kind"],"authenticated_shared_recipe")
        self.assertNotIn("billing",bundle.read_text())
        bundle.write_text(bundle.read_text()+" ")
        with self.assertRaises(subprocess.CalledProcessError):
            cycle(self.fleet,other,offline=True,shared=shared,now=self.now)
