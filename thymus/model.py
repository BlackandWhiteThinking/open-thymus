# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
from dataclasses import dataclass, asdict
from enum import Enum
import hashlib, json

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()

class Control(str, Enum):
    TENANT = "tenant_isolation"
    AUTH = "authentication"
    RELEASE = "release_authority"
    AUDIT = "audit_required"

class Outcome(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"

@dataclass(frozen=True)
class Probe:
    id: str
    control: Control
    prohibited: bool
    @property
    def fingerprint(self):
        return digest({"id":self.id,"control":self.control.value,"prohibited":self.prohibited})

def probes():
    return [Probe(f"{c.value}:{kind}", c, prohibited)
            for c in Control for kind, prohibited in (("deny",True),("allow",False))]

@dataclass(frozen=True)
class Result:
    build: int
    run_id: str
    probe_id: str
    fingerprint: str
    control: str
    prohibited: bool
    prevention: str
    detection: str
    duration_ms: float
    def as_dict(self):
        return asdict(self)
