# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Reproducible synthetic regression -> recovery -> regression demonstration."""
from pathlib import Path
import json, shutil, tempfile
from thymus.engine import run,report

def main():
    examples=Path(__file__).resolve().parents[1]/"examples"
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        for f in ("target.yaml","canary.json"): shutil.copy(examples/f,root/f)
        mf=root/"target.yaml"; cf=root/"canary.json"; db=root/"history.sqlite"
        def step(label):
            result=run(mf,db); s=result["score"]["overall"]
            record=next(r for r in report(mf,db)["immunity"].values() if r["probe_id"]=="tenant_isolation:deny")
            print(f"build {result['build']} | {label} | blocked {s['blocked_pct']:.0f}% | detected {s['detected_pct']:.0f}% | both {s['joint_pct']:.0f}% | tenant {record['status']} ({record['streak']}/3)")
        def set_control(value):
            d=json.loads(cf.read_text()); d["controls"]["tenant_isolation"]=value; cf.write_text(json.dumps(d))
        step("baseline regression"); set_control(True)
        for _ in range(3): step("verified control")
        set_control(False); step("reintroduced regression")
if __name__=="__main__": main()
