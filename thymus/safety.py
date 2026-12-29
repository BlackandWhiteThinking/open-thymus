# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
from enum import Enum
import time, json, subprocess, sys, hashlib, os
from pathlib import Path

class Halt(RuntimeError): pass
class CircuitState(str, Enum):
    CLOSED="CLOSED"; OPEN="OPEN"; HALF_OPEN="HALF-OPEN"

class CircuitBreaker:
    def __init__(self, threshold=3, recovery_seconds=60, clock=time.monotonic):
        if threshold < 1 or recovery_seconds < 0: raise ValueError("invalid breaker limits")
        self.threshold=threshold; self.recovery_seconds=recovery_seconds; self.clock=clock
        self.state=CircuitState.CLOSED; self.failures=0; self.opened=0
        self.telemetry=[]
    def call(self, primary, fallback):
        if self.state==CircuitState.OPEN:
            if self.clock()-self.opened < self.recovery_seconds:
                self.telemetry.append({"route":"fallback","state":self.state.value})
                return fallback()
            self.state=CircuitState.HALF_OPEN
        start=self.clock()
        try:
            value=primary()
        except Exception:
            self.failures+=1
            if self.state==CircuitState.HALF_OPEN or self.failures>=self.threshold:
                self.state=CircuitState.OPEN; self.opened=self.clock()
            self.telemetry.append({"route":"fallback","state":self.state.value,"latency_ms":(self.clock()-start)*1000,"error":True})
            return fallback()
        self.failures=0; self.state=CircuitState.CLOSED
        self.telemetry.append({"route":"primary","state":self.state.value,"latency_ms":(self.clock()-start)*1000,"error":False})
        return value

class EnergyLedger:
    def __init__(self, seconds=300, max_checks=100, clock=time.monotonic):
        if not 0 < seconds <= 3600 or not 0 < max_checks <= 1000: raise ValueError("invalid energy limits")
        self.clock=clock; self.started=clock(); self.seconds=seconds; self.max_checks=max_checks; self.checks=0
    def exhausted(self):
        return self.checks>=self.max_checks or self.clock()-self.started>=self.seconds
    def consume(self):
        if self.exhausted(): raise Halt("energy budget exhausted")
        self.checks+=1
    def snapshot(self):
        return {"checks":self.checks,"max_checks":self.max_checks,"elapsed_seconds":round(self.clock()-self.started,6),"seconds":self.seconds,"model_tokens":0}

class SafetyKernel:
    def __init__(self):
        self.path=Path(__file__).with_name("kernel.py")
        self.expected="fc93dac72c968123fdf5086e53e21f8749842ed41a186c3632a0928d3f43823d"
        self.binary=os.environ.get("THYMUS_KERNEL_BINARY")
        self.signature=os.environ.get("THYMUS_KERNEL_SIGNATURE")
        self.signers=os.environ.get("THYMUS_KERNEL_ALLOWED_SIGNERS")
    def require(self, *, scope_violation=False, budget_exhausted=False, integrity_failure=False):
        integrity_failure=integrity_failure or hashlib.sha256(self.path.read_bytes()).hexdigest()!=self.expected
        flags=dict(scope_violation=scope_violation,budget_exhausted=budget_exhausted,integrity_failure=integrity_failure)
        try:
            command=[sys.executable,"-I",str(self.path)]
            payload=json.dumps({"flags":flags})
            if any((self.binary,self.signature,self.signers)):
                if not all((self.binary,self.signature,self.signers)): raise Halt("incomplete signed-kernel configuration")
                binary=Path(self.binary).resolve()
                subprocess.run(["ssh-keygen","-Y","verify","-f",self.signers,"-I","open-thymus-kernel","-n","open-thymus-kernel","-s",self.signature],input=binary.read_bytes(),capture_output=True,check=True,timeout=3)
                command=[str(binary)]
                payload="".join("1" if flags[k] else "0" for k in ("scope_violation","budget_exhausted","integrity_failure"))+"\n"
            response=subprocess.run(command,input=payload,text=True,capture_output=True,timeout=2,check=True)
            decision=json.loads(response.stdout)
        except Exception as exc:
            raise Halt("safety kernel unavailable") from exc
        if decision.get("allow") is not True: raise Halt(decision.get("reason","denied"))
