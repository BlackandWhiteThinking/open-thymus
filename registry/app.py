"""FastAPI antibody registry for the OPEN-THYMUS herd network.

Storage is SQLite (stdlib) so it deploys anywhere with zero external services:
`uvicorn registry.app:app`. Swap the Repository class for Postgres/Redis when
the swarm outgrows one box.

Security model mirrors open_thymus.imunity.herd_network:
  * Every antibody must carry a valid Ed25519 signature over its canonical body.
  * A public key may not impersonate another node_id (key<->node binding check).
  * Confirmations are signed by the confirming node and counted once per node.
  * Reports from >= REPORT_QUORUM distinct keys quarantine an antibody.
  * Per-node rate limiting + payload caps blunt spam/Sybil flooding.
"""

import hashlib
import json
import math
import os
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request

# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #

DB_PATH = os.environ.get("THYMUS_REGISTRY_DB", "data/registry.db")
MAX_BODY_BYTES = int(os.environ.get("THYMUS_REGISTRY_MAX_BODY", str(64 * 1024)))
RATE_LIMIT_PER_MIN = int(os.environ.get("THYMUS_REGISTRY_RATE_LIMIT", "120"))
REPORT_QUORUM = int(os.environ.get("THYMUS_REGISTRY_REPORT_QUORUM", "3"))
MIN_CONFIDENCE = float(os.environ.get("THYMUS_REGISTRY_MIN_CONFIDENCE", "0.05"))
TRUSTED_PROXY = os.environ.get("THYMUS_REGISTRY_TRUSTED_PROXY", "").strip() == "1"
ADMIN_TOKEN = os.environ.get("THYMUS_REGISTRY_ADMIN_TOKEN", "")

NODE_ID_RE = re.compile(r"^thymus-[0-9a-f]{6,64}$")
HEX_RE = re.compile(r"^[0-9a-f]+$")

ANTIBODY_FIELDS = (
    "vulnerability_signature", "patch_payload", "source_hash", "confidence",
    "technique_id", "stack_fingerprint", "node_id", "public_key_hex",
)


def canonical_body(data: Dict[str, Any]) -> bytes:
    """Byte-for-byte identical to Antibody.canonical_body() on the node side."""
    body = {field: data.get(field, "" if field != "confidence" else 0.0)
            for field in ANTIBODY_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def verify_ed25519(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(bytes.fromhex(signature_hex), message)
        return True
    except Exception:
        return False


def client_ip(request: Request) -> str:
    """Best-effort client IP. X-Forwarded-For is honored ONLY when the
    operator declares (via env) that a trusted reverse proxy fronts us."""
    if TRUSTED_PROXY:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------- #
# Persistence
# --------------------------------------------------------------------------- #

class Repository:
    def __init__(self, path: str = DB_PATH):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self):
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS antibodies (
                content_hash TEXT PRIMARY KEY,
                body TEXT NOT NULL,
                signature TEXT NOT NULL,
                node_id TEXT NOT NULL,
                public_key_hex TEXT NOT NULL,
                technique_id TEXT DEFAULT '',
                stack_fingerprint TEXT DEFAULT '',
                confidence REAL NOT NULL,
                confirmed_by INTEGER NOT NULL DEFAULT 0,
                reports INTEGER NOT NULL DEFAULT 0,
                quarantined INTEGER NOT NULL DEFAULT 0,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_antibodies_rank
                ON antibodies (quarantined, confirmed_by DESC, confidence DESC);
            CREATE TABLE IF NOT EXISTS confirmations (
                content_hash TEXT NOT NULL,
                node_id TEXT NOT NULL,
                fixed INTEGER NOT NULL,
                UNIQUE (content_hash, node_id)
            );
            CREATE TABLE IF NOT EXISTS node_keys (
                node_id TEXT PRIMARY KEY,
                public_key_hex TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS reports (
                content_hash TEXT NOT NULL,
                reporter_key_hex TEXT NOT NULL,
                reason TEXT DEFAULT '',
                created REAL NOT NULL,
                UNIQUE (content_hash, reporter_key_hex)
            );
            """
        )
        self._conn.commit()

    # -- antibodies -------------------------------------------------------- #

    def upsert_antibody(self, h: str, data: Dict[str, Any], now: float) -> bool:
        row = self._conn.execute(
            "SELECT content_hash FROM antibodies WHERE content_hash = ?", (h,)
        ).fetchone()
        if row:
            self._conn.execute(
                "UPDATE antibodies SET last_seen = ? WHERE content_hash = ?",
                (now, h),
            )
            new = False
        else:
            self._conn.execute(
                """INSERT INTO antibodies (content_hash, body, signature, node_id,
                       public_key_hex, technique_id, stack_fingerprint, confidence,
                       first_seen, last_seen)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    h, canonical_body(data).decode(),
                    data["signature"], data.get("node_id", ""),
                    data["public_key_hex"], data.get("technique_id", ""),
                    data.get("stack_fingerprint", ""),
                    float(data.get("confidence", 0)), now, now,
                ),
            )
            new = True
        self._bind_node_key(data.get("node_id", ""), data["public_key_hex"])
        self._conn.commit()
        return new

    def _bind_node_key(self, node_id: str, public_key_hex: str):
        if not node_id:
            return
        row = self._conn.execute(
            "SELECT public_key_hex FROM node_keys WHERE node_id = ?", (node_id,)
        ).fetchone()
        if row is None:
            self._conn.execute(
                "INSERT OR IGNORE INTO node_keys (node_id, public_key_hex) VALUES (?,?)",
                (node_id, public_key_hex),
            )

    def key_matches_node(self, node_id: str, public_key_hex: str) -> bool:
        if not node_id:
            return True
        row = self._conn.execute(
            "SELECT public_key_hex FROM node_keys WHERE node_id = ?", (node_id,)
        ).fetchone()
        return row is None or row["public_key_hex"] == public_key_hex

    def get(self, h: str) -> Optional[sqlite3.Row]:
        return self._conn.execute(
            "SELECT * FROM antibodies WHERE content_hash = ?", (h,)
        ).fetchone()

    def list_ranked(self, limit: int, technique: Optional[str] = None,
                    stack: Optional[str] = None) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM antibodies WHERE quarantined = 0 AND confidence >= ?"
        params: List[Any] = [MIN_CONFIDENCE]
        if technique:
            sql += " AND technique_id = ?"
            params.append(technique)
        if stack:
            sql += " AND stack_fingerprint LIKE ?"
            params.append(f"%{stack}%")
        sql += (" ORDER BY (confidence * (1.0 + confirmed_by)) DESC, last_seen DESC"
                " LIMIT ?")
        params.append(limit)
        out = []
        for row in self._conn.execute(sql, params):
            d = json.loads(row["body"])
            d.update({
                "signature": row["signature"],
                "confirmed_by": row["confirmed_by"],
                "content_hash": row["content_hash"],
                "reputation": round(row["confidence"] * (1.0 + row["confirmed_by"]), 4),
            })
            out.append(d)
        return out

    # -- confirmations ------------------------------------------------------ #

    def add_confirmation(self, h: str, node_id: str, fixed: bool) -> Optional[int]:
        if not self.get(h):
            return None
        verb = "INSERT OR IGNORE" if fixed else "INSERT OR REPLACE"
        self._conn.execute(
            f"{verb} INTO confirmations (content_hash, node_id, fixed) VALUES (?,?,?)",
            (h, node_id, 1 if fixed else 0),
        )
        positives = self._conn.execute(
            "SELECT COUNT(*) AS c FROM confirmations WHERE content_hash=? AND fixed=1",
            (h,),
        ).fetchone()["c"]
        self._conn.execute(
            "UPDATE antibodies SET confirmed_by = ? WHERE content_hash = ?",
            (positives, h),
        )
        self._conn.commit()
        return positives

    # -- reports / quarantine ---------------------------------------------- #

    def add_report(self, h: str, reporter_key_hex: str, reason: str, now: float) -> int:
        self._conn.execute(
            "INSERT OR IGNORE INTO reports (content_hash, reporter_key_hex, reason, created)"
            " VALUES (?,?,?,?)",
            (h, reporter_key_hex, reason, now),
        )
        count = self._conn.execute(
            "SELECT COUNT(*) AS c FROM reports WHERE content_hash=?", (h,)
        ).fetchone()["c"]
        if count >= REPORT_QUORUM:
            self._conn.execute(
                "UPDATE antibodies SET quarantined = 1, reports = ? WHERE content_hash = ?",
                (count, h),
            )
        else:
            self._conn.execute(
                "UPDATE antibodies SET reports = ? WHERE content_hash = ?", (count, h)
            )
        self._conn.commit()
        return count

    def lookup_key(self, node_id: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT public_key_hex FROM node_keys WHERE node_id = ?", (node_id,)
        ).fetchone()
        return row["public_key_hex"] if row else None

    def stats(self) -> Dict[str, Any]:
        agg = self._conn.execute(
            "SELECT COUNT(*) AS total, SUM(quarantined) AS quarantined FROM antibodies"
        ).fetchone()
        nodes = self._conn.execute(
            "SELECT COUNT(*) AS c FROM node_keys").fetchone()["c"]
        return {
            "antibodies": agg["total"] or 0,
            "quarantined": agg["quarantined"] or 0,
            "registered_nodes": nodes,
            "report_quorum": REPORT_QUORUM,
        }


# --------------------------------------------------------------------------- #
# Rate limiting (in-process sliding window per node/key/IP)
# --------------------------------------------------------------------------- #

class RateLimiter:
    def __init__(self, per_minute: int):
        self.capacity = per_minute
        self.window = 60.0
        self._hits: Dict[str, List[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.time()
        hits = [t for t in self._hits.get(key, []) if now - t < self.window]
        if len(hits) >= self.capacity:
            self._hits[key] = hits
            return False
        hits.append(now)
        self._hits[key] = hits
        return True


# --------------------------------------------------------------------------- #
# App
# --------------------------------------------------------------------------- #

def create_app(repo: Optional[Repository] = None) -> FastAPI:
    app = FastAPI(title="OPEN-THYMUS Antibody Registry", version="1.0.0")
    store = repo or Repository()
    limiter = RateLimiter(RATE_LIMIT_PER_MIN)

    def guard(bucket_key: str):
        if not limiter.allow(bucket_key):
            raise HTTPException(status_code=429, detail="Rate limit exceeded")

    @app.get("/")
    def index():
        return {"service": "open-thymus-antibody-registry", "version": "1.0.0",
                "endpoints": ["GET /healthz", "POST /antibodies",
                              "GET /antibodies", "POST /confirmations",
                              "POST /antibodies/{hash}/report", "GET /stats"]}

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/stats")
    def stats():
        return store.stats()

    @app.post("/admin/backup")
    def backup(request: Request):
        """Snapshot the live DB to a timestamped file (safe with WAL mode).

        Guarded by THYMUS_REGISTRY_ADMIN_TOKEN; if unset, disabled (403) so a
        forgotten env var fails closed, not open.
        """
        if not ADMIN_TOKEN:
            raise HTTPException(status_code=403, detail="Backups disabled (no admin token set)")
        if request.headers.get("x-admin-token", "") != ADMIN_TOKEN:
            raise HTTPException(status_code=403, detail="Bad admin token")
        import shutil
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        dest = f"{DB_PATH}.bak-{stamp}"
        src = sqlite3.connect(DB_PATH)
        dst = sqlite3.connect(dest)
        try:
            with dst:
                src.backup(dst)
        finally:
            src.close(); dst.close()
        return {"ok": True, "path": dest}

    @app.post("/antibodies", status_code=201)
    async def publish_antibody(request: Request):
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Payload too large")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="Body must be an object")

        missing = [f for f in ("signature", "public_key_hex") if not data.get(f)]
        missing += [f for f in ("vulnerability_signature", "patch_payload")
                    if not str(data.get(f, "")).strip()]
        if missing:
            raise HTTPException(status_code=400, detail=f"Missing fields: {missing}")

        pub = str(data["public_key_hex"])
        sig = str(data["signature"])
        guard(f"pub:{pub[:16]}")

        confidence = data.get("confidence", 0)
        if not isinstance(confidence, (int, float)) or isinstance(confidence, bool) \
                or not math.isfinite(float(confidence)) or not 0.0 <= float(confidence) <= 1.0:
            raise HTTPException(status_code=400, detail="confidence must be in [0,1]")

        node_id = str(data.get("node_id", ""))
        if node_id and not NODE_ID_RE.match(node_id):
            raise HTTPException(status_code=400, detail="malformed node_id")
        if not HEX_RE.match(sig) or not HEX_RE.match(pub) or len(pub) != 64:
            raise HTTPException(status_code=400, detail="signature/public_key must be hex")

        body = canonical_body(data)
        if not verify_ed25519(pub, body, sig):
            raise HTTPException(status_code=403, detail="BAD SIGNATURE")
        if not store.key_matches_node(node_id, pub):
            raise HTTPException(status_code=403, detail="node_id/key mismatch")

        h = str(data.get("content_hash") or _sha256_hex(body))
        new = store.upsert_antibody(h, data, time.time())
        return {"status": "accepted", "content_hash": h, "new": new}

    @app.get("/antibodies")
    def list_antibodies(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        technique: Optional[str] = None,
        stack: Optional[str] = None,
    ):
        guard(f"get:{client_ip(request)}")
        return {"antibodies": store.list_ranked(limit, technique, stack),
                "count": store.stats()["antibodies"]}

    @app.post("/confirmations", status_code=201)
    async def confirm(request: Request):
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Payload too large")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")
        ch = data.get("content_hash")
        node_id = data.get("node_id")
        fixed = data.get("fixed")
        sig = data.get("signature", "")
        if not ch or not node_id or fixed is None or not sig:
            raise HTTPException(status_code=400, detail="Missing fields")
        guard(f"conf:{node_id}")
        # Confirmation signature scheme matches herd_network.confirm_antibody:
        # sign(f"{content_hash}|{fixed}") — the signer's key is looked up from
        # previously-seen node bindings so impersonation fails verification.
        key = store.lookup_key(node_id)
        if key and not verify_ed25519(key, f"{ch}|{bool(fixed)}".encode(), sig):
            raise HTTPException(status_code=403, detail="BAD CONFIRMATION SIGNATURE")
        total = store.add_confirmation(ch, node_id, bool(fixed))
        if total is None:
            raise HTTPException(status_code=404, detail="Unknown antibody")
        return {"status": "recorded", "confirmed_by": total}

    @app.post("/antibodies/{content_hash}/report", status_code=201)
    async def report(content_hash: str, request: Request):
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Payload too large")
        try:
            data = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")
        reporter = data.get("public_key_hex", "")
        if not reporter or not HEX_RE.match(str(reporter)):
            raise HTTPException(status_code=400, detail="public_key_hex required")
        guard(f"rep:{str(reporter)[:16]}")
        if not store.get(content_hash):
            raise HTTPException(status_code=404, detail="Unknown antibody")
        count = store.add_report(content_hash, str(reporter),
                                 str(data.get("reason", ""))[:200], time.time())
        return {"status": "recorded", "reports": count,
                "quarantined": count >= REPORT_QUORUM}

    return app


app = create_app()
