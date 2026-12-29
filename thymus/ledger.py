# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Append-only event log; projections derive only from validated chained events."""
import sqlite3, json, datetime
from .model import canonical, digest

class IntegrityError(RuntimeError): pass

class Ledger:
    def __init__(self,path):
        self.db=sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, payload TEXT NOT NULL, hash TEXT NOT NULL)")
        self.db.execute("CREATE TRIGGER IF NOT EXISTS no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append-only'); END")
        self.db.execute("CREATE TRIGGER IF NOT EXISTS no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append-only'); END")
        self.db.commit()
    def events(self):
        previous="0"*64; result=[]; expected=1
        for seq,prev,payload,hash_ in self.db.execute("SELECT seq,previous,payload,hash FROM events ORDER BY seq"):
            try: row=json.loads(payload)
            except ValueError as e: raise IntegrityError("invalid payload") from e
            if seq!=expected or prev!=previous or hash_!=digest([seq,prev,row]):
                raise IntegrityError(f"chain invalid at entry {seq}")
            result.append(row); previous=hash_; expected+=1
        return result
    def append(self,row):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            events=self.events()
            if row.get("build") != len(events)+1: raise IntegrityError("duplicate or nonsequential build")
            previous=self.db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            previous=previous[0] if previous else "0"*64
            seq=len(events)+1
            self.db.execute("INSERT INTO events VALUES(?,?,?,?)",(seq,previous,canonical(row),digest([seq,previous,row])))
    def verify(self):
        return len(self.events())
    def close(self): self.db.close()

def project(events, *, passes=3, decay_builds=10, decay_days=30, now=None):
    now=now or datetime.datetime.now(datetime.timezone.utc)
    rows={}; latest=len(events)
    def expire(s, build, at):
        if s["last_pass"] is None: return
        elapsed=(at-datetime.datetime.fromisoformat(s["last_at"])).total_seconds()/86400
        if build-s["last_pass"]>=decay_builds or elapsed>=decay_days:
            if s["status"] in ("IMMUNE","PENDING"):
                s.update(status="STALE",streak=0)
    for event in events:
        at=datetime.datetime.fromisoformat(event["at"])
        for s in rows.values(): expire(s,event["build"],at)
        for r in event["results"]:
            key=r["fingerprint"]
            s=rows.setdefault(key,{"probe_id":r["probe_id"],"control":r["control"],"status":"PENDING","streak":0,"last_pass":None,"last_at":None,"prevention":"UNKNOWN","detection":"UNKNOWN"})
            s.update(prevention=r["prevention"],detection=r["detection"])
            achieved=r["prevention"]=="PASS" and (not r["prohibited"] or r["detection"]=="PASS")
            if achieved:
                s.update(streak=s["streak"]+1,last_pass=event["build"],last_at=event["at"])
                s["status"]="IMMUNE" if s["streak"]>=passes else "PENDING"
            else:
                s.update(streak=0,status="REGRESSED" if r["prevention"]=="FAIL" or r["detection"]=="FAIL" else "UNCONFIRMED")
    for s in rows.values(): expire(s,latest,now)
    return rows
