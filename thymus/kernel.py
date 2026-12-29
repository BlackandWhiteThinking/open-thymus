# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Separate-process policy decision. No sockets, execution hooks or patch capability."""
import json, sys

def evaluate(data):
    required={"scope_violation","budget_exhausted","integrity_failure"}
    flags=data.get("flags",{})
    if set(flags)!=required or any(type(v) is not bool for v in flags.values()):
        return {"allow":False,"reason":"invalid flags"}
    if any(flags.values()):
        return {"allow":False,"reason":",".join(sorted(k for k,v in flags.items() if v))}
    return {"allow":True,"reason":"all three stop flags clear"}

if __name__=="__main__":
    try:
        print(json.dumps(evaluate(json.load(sys.stdin))))
    except Exception:
        print(json.dumps({"allow":False,"reason":"invalid input"}))
