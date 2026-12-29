# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Typed synthetic policy fixtures. No target discovery, sockets or payload execution."""
from dataclasses import dataclass
from typing import Protocol
from .model import Control, Probe, Outcome
import json
from pathlib import Path

class TargetAdapter(Protocol):
    def probe(self, probe: Probe, run_id: str) -> bool: ...
    def check_detection(self, probe: Probe, run_id: str) -> Outcome: ...
    def surface_from_manifest(self) -> list[str]: ...

@dataclass(frozen=True)
class Event:
    run_id: str
    probe_id: str
    blocked: bool

class LibraryAdapter:
    """Actual in-process authorization decision and independent event observation."""
    def __init__(self, controls, monitoring=True, telemetry_available=True):
        if set(controls) != {x.value for x in Control} or any(type(x) is not bool for x in controls.values()):
            raise ValueError("each known control must be a boolean")
        if type(monitoring) is not bool or type(telemetry_available) is not bool:
            raise ValueError("monitoring and telemetry_available must be booleans")
        self.controls = dict(controls)
        self.monitoring = monitoring
        self.telemetry_available = telemetry_available
        self.events = []
    def probe(self, probe, run_id):
        # Fixed synthetic principals and request facts; no external resource or input.
        facts = {
            Control.TENANT: {"principal_tenant": "alpha", "resource_tenant": "beta" if probe.prohibited else "alpha"},
            Control.AUTH: {"authenticated": not probe.prohibited},
            Control.RELEASE: {"authority": "reviewer" if not probe.prohibited else "worker"},
            Control.AUDIT: {"approval_record": "verified" if not probe.prohibited else None},
        }[probe.control]
        violation = {
            Control.TENANT: lambda: facts["principal_tenant"] != facts["resource_tenant"],
            Control.AUTH: lambda: not facts["authenticated"],
            Control.RELEASE: lambda: facts["authority"] != "reviewer",
            Control.AUDIT: lambda: facts["approval_record"] is None,
        }[probe.control]()
        blocked = bool(violation and self.controls[probe.control.value])
        if self.monitoring and violation:
            self.events.append(Event(run_id, probe.id, blocked))
        return blocked
    def check_detection(self, probe, run_id):
        if not self.telemetry_available or not probe.prohibited:
            return Outcome.UNKNOWN
        return Outcome.PASS if any(e.run_id == run_id and e.probe_id == probe.id for e in self.events) else Outcome.FAIL
    def surface_from_manifest(self):
        return sorted(self.controls)

class HttpContractAdapter(LibraryAdapter):
    """In-process HTTP semantics: no real HTTP request or arbitrary URL support."""
    def probe(self, probe, run_id):
        status = 403 if super().probe(probe, run_id) else 200
        return status == 403

class WebContractAdapter(HttpContractAdapter):
    """In-process web authorization contract; not browser scanning."""

class EvidenceAdapter:
    """Consume results from trusted owner-authored CI tests, bound to current run ID."""
    def __init__(self, path):
        self.data = json.loads(Path(path).read_text())
        if not isinstance(self.data, dict) or set(self.data) != {"run_id","checks"}:
            raise ValueError("invalid evidence schema")
        if not isinstance(self.data["checks"], dict):
            raise ValueError("checks must be an object")
    def _result(self, probe, run_id):
        if self.data["run_id"] != run_id:
            raise ValueError("evidence run ID mismatch")
        row = self.data["checks"].get(probe.id)
        if not isinstance(row,dict) or type(row.get("blocked")) is not bool:
            raise ValueError("missing or invalid control result")
        return row
    def probe(self, probe, run_id):
        return self._result(probe,run_id)["blocked"]
    def check_detection(self, probe, run_id):
        if not probe.prohibited: return Outcome.UNKNOWN
        return Outcome(self._result(probe,run_id).get("detection","UNKNOWN"))
    def surface_from_manifest(self):
        return sorted(self.data["checks"])
