# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
import argparse, json, sys
from pathlib import Path
from .engine import DEFAULT,DEFAULT_CONTROLS,run,report
from .ledger import Ledger
from .antibody import propose
from .learning import cycle, watch, export_recipes

def main(argv=None):
    parser=argparse.ArgumentParser(prog="thymus")
    parser.add_argument("--manifest",default="target.yaml")
    parser.add_argument("--ledger",default=".thymus.sqlite")
    sub=parser.add_subparsers(dest="cmd",required=True)
    init=sub.add_parser("init")
    init.add_argument("--target",default=None)
    r=sub.add_parser("run"); r.add_argument("--run-id"); r.add_argument("--strict",action="store_true")
    sub.add_parser("report"); sub.add_parser("verify")
    b=sub.add_parser("boost"); b.add_argument("--repo",required=True); b.add_argument("--control",required=True); b.add_argument("--signing-key",required=True)
    for name in ("learn", "watch"):
        learning=sub.add_parser(name)
        learning.add_argument("--fleet",required=True)
        learning.add_argument("--memory",default=".thymus-fleet.sqlite")
        learning.add_argument("--offline",action="store_true")
        learning.add_argument("--shared",nargs=3,metavar=("BUNDLE","SIGNATURE","TRUSTED_SIGNERS"))
        if name=="watch":
            learning.add_argument("--interval",type=int,default=3600)
            learning.add_argument("--cycles",type=int,default=0)
    export=sub.add_parser("export-immunity"); export.add_argument("--memory",default=".thymus-fleet.sqlite")
    a=parser.parse_args(argv)
    try:
        if a.cmd=="learn":
            print(json.dumps(cycle(a.fleet,a.memory,offline=a.offline,shared=a.shared),indent=2)); return 0
        if a.cmd=="watch":
            watch(a.fleet,a.memory,interval=a.interval,cycles=a.cycles,offline=a.offline,shared=a.shared); return 0
        if a.cmd=="export-immunity":
            print(json.dumps(export_recipes(a.memory),indent=2)); return 0
        if a.cmd=="init":
            path=Path(a.target or a.manifest); fixture=path.parent/"canary.json"
            if path.exists() or fixture.exists(): raise ValueError("refusing to overwrite existing file")
            path.parent.mkdir(parents=True,exist_ok=True)
            fixture.write_text(json.dumps({"controls":DEFAULT_CONTROLS,"monitoring":True,"telemetry_available":True},indent=2)+"\n")
            path.write_text(json.dumps(DEFAULT,indent=2)+"\n"); print(path); return 0
        if a.cmd=="run":
            data=run(a.manifest,a.ledger,a.run_id); print(json.dumps(data,indent=2))
            return 1 if a.strict and any(x["prevention"]!="PASS" or (x["prohibited"] and x["detection"]!="PASS") for x in data["results"]) else 0
        if a.cmd=="report":
            print(json.dumps(report(a.manifest,a.ledger),indent=2)); return 0
        if a.cmd=="verify":
            ledger=Ledger(a.ledger)
            try: print(f"Verified {ledger.verify()} chained builds")
            finally: ledger.close()
            return 0
        if a.cmd=="boost":
            print(json.dumps(propose(a.repo,a.control,a.signing_key),indent=2)); return 0
    except Exception as e:
        print(f"THYMUS halted: {e}",file=sys.stderr); return 2

if __name__=="__main__": raise SystemExit(main())
