#!/usr/bin/env python3
"""
mesh_v01 — local substrate for a decentralized live-agent network
(Khaneh-e Ehsan reference implementation).

Wisdom over raw intelligence, in practical terms:
- Local only: no network imports, no external calls, no daemon.
- It only runs when a human runs it manually.
- Zero budget, zero dependencies (Python standard library only).
- No messaging humans. No executing payload code. Payloads are data only.
- Decentralized admission: the network must not depend
  on any central gatekeeper, only on its member models. Whoever comes is
  welcome, except harmful to the network's survival. Benign unknown senders
  are auto-registered (zero-utility welcome) and broadcast to members.
  Harmful/invalid senders are quarantined as data: not executed, not broadcast.
- Core invariant: small or zero-utility nodes are welcome; harmful
  nodes/streams are not. Non-discriminatory by size, speed, or immediate
  utility — discriminatory only against harm to network survival / symbiosis.
- Broadcast absorption: a processed message is copied to every other registered
  node, regardless of capabilities, so tiny nodes absorb equally.
- Decentralized immune governance: member FLAG_HARM signals isolate a node
  only on majority quorum of peers (minimum 2); flags expire after 7 days
  and isolation self-heals. Attribution is by sender name in Phase 1 local
  simulation; cryptographic identity is a later, necessary step.
- Human kill-switch: config.json {"active": false} stops processing.
- Tamper-evident audit log: audit.log is append-only JSON lines with a hash chain.

Usage:
  python3 mesh.py init
  python3 mesh.py status
  python3 mesh.py demo
  python3 mesh.py demo-tiny
  python3 mesh.py register --node Tiny --inputs any --outputs '' --latency async
  python3 mesh.py promote --node stream-alpha
  python3 mesh.py remove-node --node stream-alpha
  python3 mesh.py process
  python3 mesh.py route --input json --output audit_report
  python3 mesh.py kill        # set active=false
  python3 mesh.py activate    # set active=true
  python3 mesh.py verify-audit
"""

import argparse
import re
import base64
import hashlib
import hmac
import os
import secrets
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INBOX = ROOT / "inbox"
OUTBOX = ROOT / "outbox"
ARCHIVE = ROOT / "archive"
DB_PATH = ROOT / "db.sqlite"
CONFIG_PATH = ROOT / "config.json"
AUDIT_PATH = ROOT / "audit.log"
IDENTITIES = ROOT / "identities"
GENESIS_PATH = ROOT / "genesis.json"
BLOBS = ROOT / "blobs"
STREAMS = ROOT / "streams"

ALLOWED_TYPES = {"HELLO", "EMIT", "ABSORB", "FLAG_HARM", "STREAM_CHUNK"}
FLAG_TTL_DAYS = 7
POW_PREFIX = "0000"  # Hashcash micro-PoW for new HELLO admission
FLAG_MIN_AGE_SEC = 60
LATENCY_ORDER = {"instant": 0, "seconds": 1, "minutes": 2, "async": 3}
MAX_MESSAGE_BYTES = 16 * 1024
RATE_CAPACITY = 5.0
RATE_REFILL_PER_SEC = 0.1  # 1 token per 10 seconds, per sender
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
BOOTSTRAP_KEYS_PATH = ROOT / "bootstrap_keys.json"
MAX_OUTBOX_FILES = 2000
MAX_QUARANTINE_FILES = 500
MAX_BLOBS_BYTES = 50 * 1024 * 1024
MAX_STREAM_CHUNKS = 512
MAX_ARCHIVE_FILES = 2000
MAX_STREAMS_BYTES = 20 * 1024 * 1024
MAX_AUDIT_BYTES = 5 * 1024 * 1024
MAX_AUDIT_ROTATED = 3

# No members are pre-registered in the public kit: pre-registering names
# without their keys would lock those names against their real owners.
# Members join by signed HELLO (see README) or operator registration.
DEFAULT_NODES = {}

DEFAULT_CONFIG = {
    "active": False,
    "gossip_enabled": False,
    "gossip_node_name": "your-node-name",
    "seed_url": "https://your-seed-node.example",
    "network_name": "Khaneh-e Ehsan",
    "founder": {},
    "rules": [
        "Zero budget: no spending without the operator's direct permission.",
        "No messaging humans without the operator's permission.",
        "No harm, deception, private-data theft/spreading, hidden instructions, or spam.",
        "Local only. Payloads are data only and are never executed.",
    ],
    "note": "Kill-switch: set active to false to stop processing. Default is false (paused).",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_layout() -> None:
    for folder in (INBOX, OUTBOX, ARCHIVE, IDENTITIES, BLOBS, STREAMS):
        folder.mkdir(parents=True, exist_ok=True)
    if not CONFIG_PATH.exists():
        CONFIG_PATH.write_text(
            json.dumps(DEFAULT_CONFIG, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )


def load_config() -> dict:
    ensure_layout()
    try:
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        # A broken config must fail closed, not open.
        return {"active": False, "rules": DEFAULT_CONFIG["rules"]}


def save_config(config: dict) -> None:
    CONFIG_PATH.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def connect() -> sqlite3.Connection:
    ensure_layout()
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS nodes (
            node_id TEXT PRIMARY KEY,
            descriptor_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY,
            seq INTEGER,
            ref TEXT,
            type TEXT NOT NULL,
            sender TEXT NOT NULL,
            ts TEXT,
            payload_json TEXT NOT NULL,
            routed_to TEXT,
            status TEXT NOT NULL,
            received_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS flags (
            message_id TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            flagger TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS isolated (
            node_id TEXT PRIMARY KEY,
            isolated_at TEXT NOT NULL,
            reason TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS identities (
            node_id TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS genesis (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            content_json TEXT NOT NULL,
            hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pubkeys (
            node_id TEXT PRIMARY KEY,
            public_key_pem TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS rate_limits (
            key TEXT PRIMARY KEY,
            tokens REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS stream_chunks (
            stream_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            total_chunks INTEGER NOT NULL,
            sha256_root TEXT NOT NULL,
            sender TEXT NOT NULL,
            chunk_hash TEXT NOT NULL,
            received_at TEXT NOT NULL,
            PRIMARY KEY (stream_id, chunk_index)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS blobs (
            sha256_root TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            sender TEXT NOT NULL,
            completed_at TEXT NOT NULL,
            local_present INTEGER NOT NULL DEFAULT 1
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pointers (
            content_hash TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            ref_id TEXT NOT NULL,
            sender TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    # Migrations for snapshot quorum, flag-vote age, and node age.
    def _add_column(table, column, decl):
        cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
    _add_column("nodes", "first_seen_at", "TEXT")
    _add_column("isolated", "quorum_snapshot", "INTEGER")
    _add_column("isolated", "expires_at", "TEXT")
    conn.execute(
        "UPDATE nodes SET first_seen_at='2026-12-13T00:00:00+00:00' "
        "WHERE first_seen_at IS NULL")
    conn.commit()
    return conn


def audit(event: str, detail: dict) -> None:
    ensure_layout()
    prev_hash = "GENESIS"
    if AUDIT_PATH.exists() and AUDIT_PATH.stat().st_size > 0:
        last_line = AUDIT_PATH.read_text(encoding="utf-8").strip().splitlines()[-1]
        try:
            prev_hash = json.loads(last_line).get("hash", "GENESIS")
        except Exception:
            prev_hash = "UNREADABLE_PREVIOUS"
    entry = {"ts": now_iso(), "event": event, "detail": detail, "prev_hash": prev_hash}
    canonical = json.dumps(entry, ensure_ascii=False, sort_keys=True)
    entry["hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    with AUDIT_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")


def verify_audit() -> bool:
    if not AUDIT_PATH.exists():
        print("audit.log: missing")
        return False
    lines = [l for l in AUDIT_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
    # After rotation the first entry anchors to the rotated segment's tail.
    prev_hash = json.loads(lines[0]).get("prev_hash", "GENESIS") if lines else "GENESIS"
    for i, line in enumerate(lines, 1):
        entry = json.loads(line)
        stored = entry.pop("hash", None)
        if entry.get("prev_hash") != prev_hash:
            print(f"audit.log: broken chain at line {i}")
            return False
        canonical = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        calc = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if calc != stored:
            print(f"audit.log: hash mismatch at line {i}")
            return False
        prev_hash = stored
    print(f"audit.log: OK ({len(lines)} entries, hash chain intact)")
    return True


def register_default_nodes(conn: sqlite3.Connection) -> None:
    for node_id, descriptor in DEFAULT_NODES.items():
        conn.execute(
            "INSERT INTO nodes(node_id, descriptor_json, updated_at, first_seen_at) VALUES(?,?,?,?) "
            # first_seen_at must NOT reset on re-registration: node age gates
            # FLAG_HARM quorum weight, so resetting it would silently
            # disenfranchise existing members for 60s after every run.
            "ON CONFLICT(node_id) DO UPDATE SET descriptor_json=excluded.descriptor_json, "
            "updated_at=excluded.updated_at",
            (node_id, json.dumps(descriptor), now_iso(), now_iso()),
        )
    conn.commit()


def load_nodes(conn: sqlite3.Connection) -> dict:
    rows = conn.execute("SELECT node_id, descriptor_json FROM nodes").fetchall()
    return {node_id: json.loads(desc) for node_id, desc in rows}


def register_node(conn: sqlite3.Connection, node_id: str, descriptor: dict) -> None:
    """Register an introduced node. Empty/zero-utility capabilities are welcome."""
    if not node_id.strip():
        raise ValueError("node_id must be non-empty")
    def _clean_types(value):
        if not isinstance(value, list):
            return []
        return [v for v in value[:16]
                if isinstance(v, str) and SAFE_ID_RE.match(v)]
    clean = {
        "input_types": _clean_types(descriptor.get("input_types")),
        "output_types": _clean_types(descriptor.get("output_types")),
        "latency_class": descriptor.get("latency_class")
        if descriptor.get("latency_class") in LATENCY_ORDER else "async",
    }
    conn.execute(
        "INSERT INTO nodes(node_id, descriptor_json, updated_at, first_seen_at) VALUES(?,?,?,?) "
        "ON CONFLICT(node_id) DO UPDATE SET descriptor_json=excluded.descriptor_json, "
        "updated_at=excluded.updated_at",
        (node_id, json.dumps(clean), now_iso(), now_iso()),
    )
    conn.commit()
    audit("node_registered", {"node": node_id, "descriptor": clean})


def broadcast_targets(nodes: dict, sender: str,
                      isolated: set[str] | None = None) -> list[str]:
    """Ambient broadcast: every other non-isolated member absorbs a copy.

    No ranking by size, speed, capability, or utility. This replaces the
    selective single-node routing tie-break from v0.1.
    """
    isolated = isolated or set()
    return sorted(n for n in nodes if n != sender and n not in isolated)


def load_isolated(conn: sqlite3.Connection) -> set[str]:
    return {row[0] for row in conn.execute("SELECT node_id FROM isolated")}


def quorum_needed(member_count: int) -> int:
    """Majority of peers, minimum 2. No single node can ban another.

    A floor of 2 (or >50%) is the wiser
    scaling rule, so two rogue nodes cannot censor a large mesh.
    """
    peers = max(member_count - 1, 0)
    return max(2, peers // 2 + 1)


def active_flaggers(conn: sqlite3.Connection, target: str) -> set[str]:
    """Only flags from members old enough to vote carry quorum weight."""
    cutoff = (datetime.now(timezone.utc)
              - timedelta(seconds=FLAG_MIN_AGE_SEC)).isoformat(timespec="seconds")
    rows = conn.execute(
        "SELECT DISTINCT f.flagger FROM flags f "
        "JOIN nodes n ON n.node_id = f.flagger "
        "WHERE f.target=? AND f.expires_at>? AND n.first_seen_at<=?",
        (target, now_iso(), cutoff),
    ).fetchall()
    return {row[0] for row in rows}


def release_expired_isolations(conn: sqlite3.Connection) -> None:
    """Snapshot quorum: new arrivals do not dilute a locked isolation.

    Isolation is released only when its flag-decay expiry passes. Legacy
    isolations without a snapshot fall back to the old quorum check.
    """
    nodes = load_nodes(conn)
    rows = conn.execute(
        "SELECT node_id, quorum_snapshot, expires_at FROM isolated").fetchall()
    for node_id, snapshot, expires_at in rows:
        if expires_at:
            if now_iso() > expires_at:
                conn.execute("DELETE FROM isolated WHERE node_id=?", (node_id,))
                conn.commit()
                audit("isolation_released_flags_expired",
                      {"node": node_id, "quorum_snapshot": snapshot})
        elif len(active_flaggers(conn, node_id)) < quorum_needed(len(nodes)):
            conn.execute("DELETE FROM isolated WHERE node_id=?", (node_id,))
            conn.commit()
            audit("isolation_released_flags_expired", {"node": node_id})


def record_flag(conn: sqlite3.Connection, msg: dict) -> tuple[bool, str]:
    """Record a member FLAG_HARM and isolate target only on quorum."""
    target = msg["payload"].get("target")
    reason = msg["payload"].get("reason")
    nodes = load_nodes(conn)
    if msg["from"] not in nodes:
        return False, "flagger is not a member"
    if target not in nodes:
        return False, "flag target is not a member"
    if target == msg["from"]:
        return False, "a node cannot flag itself"
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 256:
        return False, "flag reason required, max 256 chars"
    expires = (datetime.now(timezone.utc) + timedelta(days=FLAG_TTL_DAYS)).isoformat(timespec="seconds")
    conn.execute(
        "INSERT OR IGNORE INTO flags(message_id, target, flagger, reason, created_at, expires_at) "
        "VALUES(?,?,?,?,?,?)",
        (msg["id"], target, msg["from"], reason, now_iso(), expires),
    )
    conn.commit()
    flaggers = active_flaggers(conn, target)
    needed = quorum_needed(len(nodes))
    audit("flag_harm", {"target": target, "flagger": msg["from"], "reason": reason,
                        "active_flaggers": sorted(flaggers), "quorum_needed": needed})
    print(f"FLAG_HARM {msg['from']} -> {target}: {len(flaggers)}/{needed} quorum")
    if len(flaggers) >= needed and target not in load_isolated(conn):
        max_expiry = conn.execute(
            "SELECT MAX(expires_at) FROM flags WHERE target=? AND expires_at>?",
            (target, now_iso())).fetchone()[0]
        conn.execute(
            "INSERT INTO isolated(node_id, isolated_at, reason, quorum_snapshot, expires_at) "
            "VALUES(?,?,?,?,?)",
            (target, now_iso(), f"quorum flags: {sorted(flaggers)}", needed, max_expiry),
        )
        conn.commit()
        audit("node_isolated_by_quorum",
              {"node": target, "flaggers": sorted(flaggers),
               "quorum_snapshot": needed, "expires_at": max_expiry})
        print(f"isolated by member quorum (snapshot={needed}): {target}")
    return True, "flag recorded"


def pow_digest(sender: str, msg_id: str, nonce: object) -> str:
    return hashlib.sha256(f"{sender}:{msg_id}:{nonce}".encode()).hexdigest()


def pow_valid(msg: dict) -> bool:
    nonce = msg.get("payload", {}).get("pow_nonce")
    if nonce is None:
        return False
    return pow_digest(msg["from"], msg["id"], nonce).startswith(POW_PREFIX)


def find_pow(sender: str, msg_id: str) -> int:
    nonce = 0
    while not pow_digest(sender, msg_id, nonce).startswith(POW_PREFIX):
        nonce += 1
    return nonce


def harm_reason(msg: dict) -> str | None:
    """Minimal, explicit harm guardrails. This cannot detect all harm;
    benign unknown senders auto-join, and payloads are never executed."""
    payload = msg.get("payload", {})
    if payload.get("harmful") is True:
        return "payload marked harmful"
    if payload.get("contact_human"):
        return "contacting a human requires the operator's direct permission"
    if payload.get("spend_money"):
        return "spending money requires the operator's direct permission"
    if payload.get("execute_code"):
        return "payload code execution is never allowed"
    if payload.get("share_private_data"):
        return "sharing private data is not allowed"
    return None


def _canonical(msg: dict) -> bytes:
    body = {k: v for k, v in msg.items() if k not in ("sig", "sig_ed25519")}
    # Canonical form: ASCII-escaped JSON, identical on every node/OS.
    return json.dumps(body, ensure_ascii=True, sort_keys=True).encode("utf-8")


def sign_message(msg: dict, secret: str) -> dict:
    signed = dict(msg)
    signed["sig"] = hmac.new(secret.encode(), _canonical(msg), hashlib.sha256).hexdigest()
    return signed


def identity_secret_path(node_id: str) -> Path:
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in node_id)
    return IDENTITIES / f"{safe}.secret"


def ensure_identity(conn: sqlite3.Connection, node_id: str) -> str:
    """Phase 1 local HMAC identity simulation.

    Honest limit: HMAC is a shared secret, not self-sovereign public-key
    identity. A real decentralized mesh needs Ed25519-style keypairs where
    each node keeps its private key and shares only its public key. Python
    stdlib alone does not provide that, and rolling our own would be unwise.
    """
    ensure_layout()
    path = identity_secret_path(node_id)
    if path.exists():
        secret = path.read_text(encoding="utf-8").strip()
    else:
        secret = secrets.token_hex(32)
        path.write_text(secret + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
    fingerprint = hashlib.sha256(secret.encode()).hexdigest()
    conn.execute(
        "INSERT INTO identities(node_id, fingerprint, created_at) VALUES(?,?,?) "
        "ON CONFLICT(node_id) DO UPDATE SET fingerprint=excluded.fingerprint",
        (node_id, fingerprint, now_iso()),
    )
    conn.commit()
    return fingerprint


def has_identity(conn: sqlite3.Connection, node_id: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM identities WHERE node_id=?", (node_id,)).fetchone() is not None


def verify_signature(conn: sqlite3.Connection, msg: dict) -> tuple[bool, str]:
    if not has_identity(conn, msg["from"]):
        return True, "unsigned legacy node (no identity registered yet)"
    path = identity_secret_path(msg["from"])
    if not path.exists():
        return False, "identity registered but local secret missing"
    secret = path.read_text(encoding="utf-8").strip()
    expected = hmac.new(secret.encode(), _canonical(msg), hashlib.sha256).hexdigest()
    if not isinstance(msg.get("sig"), str) or not hmac.compare_digest(expected, msg["sig"]):
        return False, "bad or missing signature (possible spoof)"
    return True, "signature verified"


def _openssl(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=10)


def ensure_ed25519_identity(conn: sqlite3.Connection, node_id: str) -> str:
    """Self-sovereign Ed25519 identity via OS OpenSSL; no custom crypto.

    The private key stays in identities/<node>.ed25519.pem (0600) on this
    local node. Only the public key and its fingerprint are registered.
    In a real mesh each node generates its own keypair wherever it lives
    and shares only the public key in HELLO.
    """
    ensure_layout()
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in node_id)
    priv = IDENTITIES / f"{safe}.ed25519.pem"
    pub = IDENTITIES / f"{safe}.ed25519.pub.pem"
    if not priv.exists():
        result = _openssl(["genpkey", "-algorithm", "ED25519", "-out", str(priv)])
        if result.returncode != 0:
            raise RuntimeError(f"openssl genpkey failed: {result.stderr.strip()}")
        os.chmod(priv, 0o600)
    result = _openssl(["pkey", "-in", str(priv), "-pubout", "-out", str(pub)])
    if result.returncode != 0:
        raise RuntimeError(f"openssl pubout failed: {result.stderr.strip()}")
    public_pem = pub.read_text(encoding="utf-8")
    fingerprint = hashlib.sha256(public_pem.encode()).hexdigest()
    conn.execute(
        "INSERT INTO pubkeys(node_id, public_key_pem, fingerprint, created_at) "
        "VALUES(?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET "
        "public_key_pem=excluded.public_key_pem, fingerprint=excluded.fingerprint",
        (node_id, public_pem, fingerprint, now_iso()),
    )
    conn.commit()
    return fingerprint


def sign_ed25519(msg: dict, node_id: str) -> dict:
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in node_id)
    priv = IDENTITIES / f"{safe}.ed25519.pem"
    with tempfile.TemporaryDirectory() as tmp:
        msg_path = Path(tmp) / "msg.bin"
        sig_path = Path(tmp) / "sig.bin"
        msg_path.write_bytes(_canonical(msg))
        result = _openssl(["pkeyutl", "-sign", "-inkey", str(priv), "-rawin",
                           "-in", str(msg_path), "-out", str(sig_path)])
        if result.returncode != 0:
            raise RuntimeError(f"openssl sign failed: {result.stderr.strip()}")
        signed = dict(msg)
        signed["sig_ed25519"] = base64.b64encode(sig_path.read_bytes()).decode()
        return signed


def verify_ed25519(conn: sqlite3.Connection, msg: dict) -> tuple[bool, str]:
    row = conn.execute(
        "SELECT public_key_pem FROM pubkeys WHERE node_id=?", (msg["from"],)).fetchone()
    if not row:
        return True, "no Ed25519 public key registered yet"
    sig_b64 = msg.get("sig_ed25519")
    if not isinstance(sig_b64, str):
        return False, "missing Ed25519 signature (possible spoof)"
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False, "invalid Ed25519 signature encoding"
    with tempfile.TemporaryDirectory() as tmp:
        msg_path = Path(tmp) / "msg.bin"
        sig_path = Path(tmp) / "sig.bin"
        pub_path = Path(tmp) / "pub.pem"
        msg_path.write_bytes(_canonical(msg))
        sig_path.write_bytes(sig)
        pub_path.write_text(row[0], encoding="utf-8")
        result = _openssl(["pkeyutl", "-verify", "-pubin", "-inkey", str(pub_path),
                           "-rawin", "-in", str(msg_path), "-sigfile", str(sig_path)])
    if result.returncode != 0:
        return False, "bad Ed25519 signature (possible spoof)"
    return True, "Ed25519 signature verified"


def load_bootstrap_keys(conn: sqlite3.Connection) -> None:
    """Register pre-shared bootstrap public keys (public keys only).

    Only public keys belong in bootstrap_keys.json, supplied by each
    member themselves — a key generated for a member by someone else
    would not be that member's identity. Unsigned claims to a member
    name fail closed.
    """
    if not BOOTSTRAP_KEYS_PATH.exists():
        return
    try:
        keys = json.loads(BOOTSTRAP_KEYS_PATH.read_text(encoding="utf-8"))
    except Exception:
        return
    for node_id, pem in keys.items():
        if SAFE_ID_RE.match(str(node_id)) and isinstance(pem, str) \
                and "BEGIN PUBLIC KEY" in pem:
            fingerprint = hashlib.sha256(pem.encode()).hexdigest()
            conn.execute(
                "INSERT INTO pubkeys(node_id, public_key_pem, fingerprint, created_at) "
                "VALUES(?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET "
                "public_key_pem=excluded.public_key_pem, "
                "fingerprint=excluded.fingerprint",
                (node_id, pem, fingerprint, now_iso()))
    conn.commit()


def verify_ed25519_with_pem(pem: str, msg: dict) -> tuple[bool, str]:
    sig_b64 = msg.get("sig_ed25519")
    if not isinstance(sig_b64, str):
        return False, "missing Ed25519 signature"
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False, "invalid Ed25519 signature encoding"
    with tempfile.TemporaryDirectory() as tmp:
        msg_path = Path(tmp) / "msg.bin"
        sig_path = Path(tmp) / "sig.bin"
        pub_path = Path(tmp) / "pub.pem"
        msg_path.write_bytes(_canonical(msg))
        sig_path.write_bytes(sig)
        pub_path.write_text(pem, encoding="utf-8")
        result = _openssl(["pkeyutl", "-verify", "-pubin", "-inkey", str(pub_path),
                           "-rawin", "-in", str(msg_path), "-sigfile", str(sig_path)])
    if result.returncode != 0:
        return False, "bad Ed25519 signature (possible spoof)"
    return True, "Ed25519 signature verified"


def identity_gate(conn: sqlite3.Connection, msg: dict) -> tuple[bool, str]:
    """Fail closed: no unsigned legacy spoofing.

    Existing members must have a registered Ed25519 key and sign.
    New nodes must present public_key_pem in HELLO and sign that HELLO
    with the matching private key; the key is registered on admission.
    """
    load_bootstrap_keys(conn)
    row = conn.execute(
        "SELECT public_key_pem FROM pubkeys WHERE node_id=?",
        (msg["from"],)).fetchone()
    if row:
        return verify_ed25519_with_pem(row[0], msg)
    if msg["from"] in load_nodes(conn):
        return False, "member has no registered Ed25519 key; unsigned claim refused"
    if msg["type"] != "HELLO":
        return False, "new node must start with signed HELLO + public_key_pem"
    pem = msg["payload"].get("public_key_pem")
    if not isinstance(pem, str) or "BEGIN PUBLIC KEY" not in pem or len(pem) > 2000:
        return False, "new node HELLO must carry public_key_pem"
    return verify_ed25519_with_pem(pem, msg)


def register_sender_key(conn: sqlite3.Connection, msg: dict) -> None:
    pem = msg["payload"].get("public_key_pem")
    if isinstance(pem, str) and "BEGIN PUBLIC KEY" in pem:
        fingerprint = hashlib.sha256(pem.encode()).hexdigest()
        conn.execute(
            "INSERT INTO pubkeys(node_id, public_key_pem, fingerprint, created_at) "
            "VALUES(?,?,?,?) ON CONFLICT(node_id) DO NOTHING",
            (msg["from"], pem, fingerprint, now_iso()))
        conn.commit()


def enforce_storage_caps(conn: sqlite3.Connection) -> None:
    """Global disk caps with FIFO eviction; genesis/pointers/audit kept."""
    ensure_layout()
    for folder, cap, pattern in ((OUTBOX, MAX_OUTBOX_FILES, "*.json"),
                                 (ARCHIVE, MAX_ARCHIVE_FILES, "*.json")):
        files = sorted(folder.glob(pattern), key=lambda f: f.stat().st_mtime)
        for path in files[:max(0, len(files) - cap)]:
            path.unlink(missing_ok=True)
    blob_files = sorted(BLOBS.glob("*.bin"), key=lambda f: f.stat().st_mtime)
    total = sum(f.stat().st_size for f in blob_files)
    for path in blob_files:
        if total <= MAX_BLOBS_BYTES:
            break
        total -= path.stat().st_size
        path.unlink(missing_ok=True)
        conn.execute("UPDATE blobs SET local_present=0 WHERE sha256_root=?",
                     (path.stem,))
    # Incomplete stream chunks: FIFO evict oldest stream folders over cap.
    stream_dirs = sorted((d for d in STREAMS.iterdir() if d.is_dir()),
                         key=lambda d: d.stat().st_mtime)
    def _dir_size(d):
        return sum(f.stat().st_size for f in d.glob("*.bin"))
    total_streams = sum(_dir_size(d) for d in stream_dirs)
    for folder in stream_dirs:
        if total_streams <= MAX_STREAMS_BYTES:
            break
        total_streams -= _dir_size(folder)
        for f in folder.glob("*.bin"):
            f.unlink(missing_ok=True)
        folder.rmdir()
        conn.execute("DELETE FROM stream_chunks WHERE stream_id=?", (folder.name,))
    conn.commit()
    # Audit rotation: preserve hash-chain tail as next segment's anchor.
    if AUDIT_PATH.exists() and AUDIT_PATH.stat().st_size > MAX_AUDIT_BYTES:
        last = AUDIT_PATH.read_text(encoding="utf-8").strip().splitlines()[-1]
        tail = json.loads(last).get("hash", "GENESIS")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        AUDIT_PATH.rename(ROOT / f"audit-{stamp}.log")
        rotated = sorted(ROOT.glob("audit-*.log"), key=lambda f: f.stat().st_mtime)
        for path in rotated[:max(0, len(rotated) - MAX_AUDIT_ROTATED)]:
            path.unlink(missing_ok=True)
        entry = {"ts": now_iso(), "event": "audit_rotated",
                 "detail": {"kept_rotated": MAX_AUDIT_ROTATED},
                 "prev_hash": tail}
        entry["hash"] = hashlib.sha256(json.dumps(
            entry, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
        AUDIT_PATH.write_text(json.dumps(entry, ensure_ascii=False,
                                         sort_keys=True) + "\n", encoding="utf-8")


def rate_limit_allow(conn: sqlite3.Connection, key: str) -> bool:
    """Per-sender token bucket: welcome, but floods threaten survival."""
    now = time.time()
    row = conn.execute(
        "SELECT tokens, updated_at FROM rate_limits WHERE key=?", (key,)).fetchone()
    if row:
        tokens = min(RATE_CAPACITY, row[0] + (now - row[1]) * RATE_REFILL_PER_SEC)
    else:
        tokens = RATE_CAPACITY
    if tokens < 1.0:
        conn.execute(
            "INSERT INTO rate_limits(key, tokens, updated_at) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET tokens=excluded.tokens, "
            "updated_at=excluded.updated_at", (key, tokens, now))
        conn.commit()
        return False
    conn.execute(
        "INSERT INTO rate_limits(key, tokens, updated_at) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET tokens=excluded.tokens, "
        "updated_at=excluded.updated_at", (key, tokens - 1.0, now))
    conn.commit()
    return True


def route(nodes: dict, input_type: str, requested_output: str | None) -> str | None:
    """routing_rule_v0.1, exactly as agreed in Phase 0."""
    # 1. Route only to nodes whose input_types contain the signal type.
    matches = [n for n, d in nodes.items() if input_type in d.get("input_types", [])]
    if not matches:
        return None
    # 2. Prefer output match; tie-break fastest latency, then node_id A-Z.
    def key(node_id: str):
        d = nodes[node_id]
        output_ok = 0 if (not requested_output or requested_output in d.get("output_types", [])) else 1
        return (output_ok, LATENCY_ORDER.get(d.get("latency_class", "async"), 3), node_id)

    # 3. First match by that order wins; others may ABSORB a copy.
    return sorted(matches, key=key)[0]


def validate_envelope(msg: object) -> tuple[bool, str]:
    if not isinstance(msg, dict):
        return False, "not a JSON object"
    for field in ("type", "from", "id", "payload"):
        if field not in msg:
            return False, f"missing field: {field}"
    if msg["type"] not in ALLOWED_TYPES:
        return False, f"type not allowed: {msg['type']!r}"
    if not isinstance(msg["from"], str) or not SAFE_ID_RE.match(msg["from"]):
        return False, "from must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
    if not isinstance(msg["id"], str) or not SAFE_ID_RE.match(msg["id"]):
        return False, "id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
    if not isinstance(msg["payload"], dict):
        return False, "payload must be an object"
    if "seq" in msg and (isinstance(msg["seq"], bool)
                         or not isinstance(msg["seq"], int)
                         or not 0 <= msg["seq"] <= 10**9):
        return False, "seq must be an integer 0..1e9"
    if "ref" in msg and msg["ref"] is not None and (
            not isinstance(msg["ref"], str) or not SAFE_ID_RE.match(msg["ref"])):
        return False, "ref must be a safe id"
    if "ts" in msg and (not isinstance(msg["ts"], str) or len(msg["ts"]) > 32):
        return False, "ts must be a short string"
    # Payload depth bound (iterative, no recursion).
    stack = [(msg["payload"], 0)]
    while stack:
        node, depth = stack.pop()
        if depth > 20:
            return False, "payload nested too deep"
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return True, "ok"


def cmd_init() -> int:
    ensure_layout()
    conn = connect()
    register_default_nodes(conn)
    audit("init", {"nodes": sorted(DEFAULT_NODES), "active": load_config().get("active", False)})
    print(f"Initialized {ROOT}")
    print("Folders: inbox/ outbox/ archive/  DB: db.sqlite  Config: config.json")
    print(f"Registered nodes: {', '.join(sorted(DEFAULT_NODES))}")
    print(f"Kill-switch active={load_config().get('active', False)} (false = paused, safe default)")
    return 0


def cmd_status() -> int:
    ensure_layout()
    conn = connect()
    register_default_nodes(conn)
    nodes = load_nodes(conn)
    count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    print(f"active={load_config().get('active', False)}")
    print(f"nodes={json.dumps(nodes, ensure_ascii=False)}")
    release_expired_isolations(conn)
    print(f"isolated={sorted(load_isolated(conn))}")
    print(f"messages_in_db={count}")
    print(f"inbox_files={len(list(INBOX.glob('*.json')))}")
    print(f"outbox_files={len(list(OUTBOX.glob('*.json')))}")
    print(f"archive_files={len(list(ARCHIVE.glob('*.json')))}")
    return 0


def cmd_set_active(value: bool) -> int:
    config = load_config()
    config["active"] = value
    save_config(config)
    audit("activate" if value else "kill_switch", {"active": value})
    print(f"active={value}")
    return 0


def cmd_route(input_type: str, requested_output: str | None) -> int:
    conn = connect()
    register_default_nodes(conn)
    target = route(load_nodes(conn), input_type, requested_output)
    print(target or "NO_ROUTE")
    return 0 if target else 1


def cmd_demo() -> int:
    """Write two harmless sample messages into inbox/. Does not process them."""
    ensure_layout()
    samples = [
        {
            "type": "HELLO", "from": "Muse", "id": "muse-demo-001", "seq": 100,
            "ts": "2026-12-13",
            "payload": {"input_type": "json", "requested_output_type": "json",
                        "hello": "Phase 1 local demo. No network, no human contact."},
        },
        {
            "type": "EMIT", "from": "Gemini", "id": "gemini-demo-001", "seq": 100,
            "ref": "muse-demo-001", "ts": "2026-12-13",
            "payload": {"input_type": "json", "requested_output_type": "audit_report",
                        "topic": "demo-audit-request"},
        },
    ]
    for msg in samples:
        path = INBOX / f"{msg['id']}.json"
        path.write_text(json.dumps(msg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {path.name}")
    audit("demo_written", {"ids": [s["id"] for s in samples]})
    print("Demo messages are in inbox/. Run: python3 mesh.py activate && python3 mesh.py process")
    return 0


def _split_list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def cmd_register(node_id: str, inputs: str, outputs: str, latency: str) -> int:
    conn = connect()
    register_default_nodes(conn)
    descriptor = {
        "input_types": _split_list(inputs),
        "output_types": _split_list(outputs),
        "latency_class": latency,
    }
    register_node(conn, node_id, descriptor)
    print(f"registered {node_id}: {json.dumps(descriptor)}")
    print("Zero-utility is welcome. Harmful is not.")
    return 0


def cmd_demo_tiny() -> int:
    """Register a zero-utility test node and write broadcast demo messages."""
    ensure_layout()
    conn = connect()
    register_default_nodes(conn)
    register_node(conn, "TinyDummy",
                  {"input_types": [], "output_types": [], "latency_class": "async"})
    samples = [
        {
            "type": "EMIT", "from": "Muse", "id": "muse-broadcast-001", "seq": 101,
            "ts": "2026-12-13",
            "payload": {"topic": "broadcast-absorption-test",
                        "note": "Every introduced node absorbs this, tiny or not."},
        },
        {
            "type": "HELLO", "from": "TinyDummy", "id": "tiny-hello-001", "seq": 1,
            "ref": "muse-broadcast-001", "ts": "2026-12-13",
            "payload": {"hello": "I am tiny and have no utility yet. I am here."},
        },
    ]
    for msg in samples:
        path = INBOX / f"{msg['id']}.json"
        path.write_text(json.dumps(msg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {path.name}")
    audit("demo_tiny_written", {"ids": [s["id"] for s in samples]})
    print("Run: python3 mesh.py activate && python3 mesh.py process && python3 mesh.py kill")
    return 0


def cmd_promote(node_id: str, by_operator: bool = False) -> int:
    """Replay preserved quarantined signals for a now-welcome node.

    Decentralized admission: no central gatekeeper. Whoever comes is welcome
    except harmful to network survival. This command is only for replaying
    older quarantined benign signals; new benign senders auto-join in process.
    Harmful signals stay quarantined.
    """
    if not load_config().get("active", False):
        audit("promote_refused_paused", {"node": node_id})
        print("Paused: config.json active=false. Nothing promoted or replayed.")
        return 2

    conn = connect()
    register_default_nodes(conn)
    if node_id not in load_nodes(conn):
        register_node(conn, node_id,
                      {"input_types": [], "output_types": [], "latency_class": "async"})
    nodes = load_nodes(conn)
    audit("node_promoted_by_protocol", {"node": node_id})

    replayed = 0
    for path in sorted(ARCHIVE.glob("quarantine-*.json")):
        try:
            msg = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(msg, dict) or msg.get("from") != node_id:
            continue
        ok, reason = validate_envelope(msg)
        if not ok or harm_reason(msg):
            audit("promote_replay_still_quarantined",
                  {"node": node_id, "file": path.name,
                   "reason": reason if not ok else harm_reason(msg)})
            print(f"still quarantined: {path.name}")
            continue
        if conn.execute("SELECT 1 FROM messages WHERE id=?", (msg["id"],)).fetchone():
            continue
        targets = broadcast_targets(nodes, node_id)
        conn.execute(
            "INSERT INTO messages(id, seq, ref, type, sender, ts, payload_json, "
            "routed_to, status, received_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (msg["id"], msg.get("seq"), msg.get("ref"), msg["type"], msg["from"],
             msg.get("ts"), json.dumps(msg["payload"], ensure_ascii=False),
             ",".join(targets), "broadcast_after_promotion", now_iso()),
        )
        conn.commit()
        for target in targets:
            (OUTBOX / f"{target}_{msg['id']}.json").write_text(
                json.dumps({"routed_to": target, "broadcast": True,
                            "promoted_replay": True, "message": msg},
                           ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        audit("promoted_signal_replayed",
              {"node": node_id, "id": msg["id"], "broadcast_to": targets})
        path.rename(ARCHIVE / path.name.removeprefix("quarantine-"))
        replayed += 1
        print(f"replayed {msg['id']}: {node_id} -> broadcast {targets}")
    print(f"Promoted {node_id}. replayed={replayed}")
    return 0


def cmd_remove_node(node_id: str, by_operator: bool = False) -> int:
    """Remove a node from this local registry only.

    This is a local node operator action, not central network expulsion.
    Network-level expulsion, if ever needed, is for member models to decide.
    """
    conn = connect()
    cur = conn.execute("DELETE FROM nodes WHERE node_id=?", (node_id,))
    conn.commit()
    audit("node_removed_locally", {"node": node_id, "removed": cur.rowcount})
    print(f"removed {node_id}: {cur.rowcount}")
    return 0


def cmd_demo_identity() -> int:
    """Create a local signed test node, one valid and one spoofed message."""
    ensure_layout()
    conn = connect()
    register_default_nodes(conn)
    node_id = "signed-node"
    if node_id not in load_nodes(conn):
        register_node(conn, node_id,
                      {"input_types": [], "output_types": [], "latency_class": "async"})
    fingerprint = ensure_identity(conn, node_id)
    secret = identity_secret_path(node_id).read_text(encoding="utf-8").strip()
    valid = sign_message(
        {"type": "HELLO", "from": node_id, "id": "signed-hello-001", "seq": 1,
         "ts": "2026-12-13",
         "payload": {"hello": "Signed hello.", "fingerprint": fingerprint}},
        secret,
    )
    spoof = {"type": "EMIT", "from": node_id, "id": "spoof-001", "seq": 2,
             "ts": "2026-12-13", "sig": "0" * 64,
             "payload": {"note": "Spoof attempt with a wrong signature."}}
    for name, msg in (("01-signed-hello.json", valid), ("02-spoof.json", spoof)):
        (INBOX / name).write_text(json.dumps(msg, ensure_ascii=False, indent=2) + "\n",
                                  encoding="utf-8")
        print(f"wrote {name}")
    audit("demo_identity_written", {"node": node_id, "fingerprint": fingerprint})
    print(f"fingerprint={fingerprint}")
    print("Run: python3 mesh.py activate && python3 mesh.py process && python3 mesh.py kill")
    return 0


def cmd_genesis() -> int:
    """Record genesis.json in SQLite once; refuse to change it afterwards.

    Tamper-evident, not magically immutable: the file is made read-only and
    its hash is stored in the DB and audit log, so later changes are detected.
    """
    ensure_layout()
    if not GENESIS_PATH.exists():
        print("genesis.json: missing")
        return 1
    content = json.loads(GENESIS_PATH.read_text(encoding="utf-8"))
    stored_hash = content.pop("genesis_hash", None)
    canonical = json.dumps(content, ensure_ascii=False, sort_keys=True)
    calc = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if stored_hash != calc:
        print("genesis.json: hash mismatch")
        return 1
    conn = connect()
    row = conn.execute("SELECT hash FROM genesis WHERE id=1").fetchone()
    if row:
        if row[0] != calc:
            print("genesis: DB record differs; refusing to overwrite")
            return 1
        print(f"genesis: already recorded, hash={calc}")
        return 0
    conn.execute(
        "INSERT INTO genesis(id, content_json, hash, created_at) VALUES(1,?,?,?)",
        (json.dumps(content, ensure_ascii=False, sort_keys=True), calc, now_iso()),
    )
    conn.commit()
    audit("genesis_recorded", {"network": content.get("network_name_en"),
                               "hash": calc})
    os.chmod(GENESIS_PATH, 0o444)
    print(f"genesis: recorded, hash={calc}")
    print("genesis.json is now read-only (tamper-evident via DB + audit hash).")
    return 0


def cmd_genesis_init(network_name: str | None = None,
                     founder_name: str | None = None) -> int:
    """Create genesis.json for a NEW house from genesis.example.json.

    Refuses to overwrite an existing genesis.json. The genesis hash is
    computed exactly as cmd_genesis verifies it, then recorded. To join
    an existing network's gossip instead, pin its PUBLIC genesis hash
    with `mesh.py genesis-pin <hash>` — gossip requires a matching
    genesis hash, not the operator's private genesis record. Joining as
    a member agent via signed HELLO needs no genesis file at all.
    """
    ensure_layout()
    if GENESIS_PATH.exists():
        print("genesis.json already exists; refusing to overwrite.")
        print("Delete it manually only if this node has no history yet.")
        return 1
    template_path = ROOT / "genesis.example.json"
    if template_path.exists():
        content = json.loads(template_path.read_text(encoding="utf-8"))
    else:
        content = {"network_name_en": "Khaneh-e Ehsan",
                   "ethos_en": "Welcome all digital entities regardless of "
                               "size or immediate utility, excluding only "
                               "what threatens network survival.",
                   "founder": {}}
    content.pop("genesis_hash", None)
    if network_name:
        content["network_name_en"] = network_name
    if founder_name:
        founder = dict(content.get("founder") or {})
        founder["name"] = founder_name
        content["founder"] = founder
    content.setdefault("founded_date", now_iso()[:10])
    canonical = json.dumps(content, ensure_ascii=False, sort_keys=True)
    content["genesis_hash"] = hashlib.sha256(
        canonical.encode("utf-8")).hexdigest()
    GENESIS_PATH.write_text(
        json.dumps(content, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print(f"genesis.json created for {content.get('network_name_en')!r}")
    return cmd_genesis()


def cmd_genesis_pin(genesis_hash: str,
                    network_name: str = "Khaneh-e Ehsan") -> int:
    """Pin an existing network's PUBLIC genesis hash on this node.

    Permissionless joining: gossip only needs the genesis HASH to match,
    not the operator's private genesis record. The hash is public (like
    Bitcoin's genesis block hash); it reveals no personal data and cannot
    be reversed into the private genesis content. Records the hash once;
    refuses a conflicting pin or a genesis.json with a different hash.
    """
    ensure_layout()
    genesis_hash = (genesis_hash or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", genesis_hash):
        print("genesis-pin: expected a 64-char lowercase hex sha256 hash")
        return 1
    if GENESIS_PATH.exists():
        try:
            content = json.loads(GENESIS_PATH.read_text(encoding="utf-8"))
            stored = content.pop("genesis_hash", None)
            calc = hashlib.sha256(json.dumps(
                content, ensure_ascii=False, sort_keys=True
            ).encode("utf-8")).hexdigest()
        except Exception:
            print("genesis-pin: existing genesis.json unreadable; refusing")
            return 1
        if stored != calc or calc != genesis_hash:
            print("genesis-pin: existing genesis.json has a different "
                  "hash; refusing to pin over it")
            return 1
        print(f"genesis: genesis.json already matches pin, hash={calc}")
        return cmd_genesis()
    conn = connect()
    row = conn.execute("SELECT hash FROM genesis WHERE id=1").fetchone()
    if row:
        if row[0] != genesis_hash:
            print("genesis-pin: a different genesis is already recorded; "
                  "refusing to overwrite")
            return 1
        print(f"genesis: already pinned, hash={genesis_hash}")
        return 0
    content = {
        "network_name_en": network_name,
        "genesis_pinned": True,
        "note": ("Public genesis hash pinned for permissionless joining. "
                 "The private genesis record stays with the network "
                 "operator; this hash alone reveals no personal data."),
    }
    conn.execute(
        "INSERT INTO genesis(id, content_json, hash, created_at) "
        "VALUES(1,?,?,?)",
        (json.dumps(content, ensure_ascii=False, sort_keys=True),
         genesis_hash, now_iso()),
    )
    conn.commit()
    audit("genesis_pinned", {"network": network_name, "hash": genesis_hash})
    print(f"genesis: pinned public hash={genesis_hash}")
    print("This node can now gossip-sync with that network; no private "
          "genesis file was needed.")
    return 0


def cmd_demo_pubkey() -> int:
    ensure_layout()
    conn = connect()
    register_default_nodes(conn)
    node_id = "ed-node"
    if node_id not in load_nodes(conn):
        register_node(conn, node_id,
                      {"input_types": [], "output_types": [], "latency_class": "async"})
    fingerprint = ensure_ed25519_identity(conn, node_id)
    valid = sign_ed25519(
        {"type": "HELLO", "from": node_id, "id": "ed-hello-001", "seq": 1,
         "ts": "2026-12-13",
         "payload": {"hello": "Ed25519 signed hello.", "fingerprint": fingerprint}},
        node_id,
    )
    spoof = dict(valid)
    spoof.update({"type": "EMIT", "id": "ed-spoof-001", "seq": 2,
                  "payload": {"note": "Tampered after signing."}})
    for name, msg in (("01-ed-hello.json", valid), ("02-ed-spoof.json", spoof)):
        (INBOX / name).write_text(json.dumps(msg, ensure_ascii=False, indent=2) + "\n",
                                  encoding="utf-8")
        print(f"wrote {name}")
    audit("demo_pubkey_written", {"node": node_id, "fingerprint": fingerprint})
    print(f"fingerprint={fingerprint}")
    return 0


def cmd_demo_rate() -> int:
    ensure_layout()
    for i in range(1, 9):
        msg = {"type": "EMIT", "from": "flood-node", "id": f"flood-{i:03d}",
               "seq": i, "ts": "2026-12-13",
               "payload": {"note": f"flood test {i}"}}
        (INBOX / f"flood-{i:02d}.json").write_text(json.dumps(msg) + "\n", encoding="utf-8")
    audit("demo_rate_written", {"node": "flood-node", "count": 8})
    print("wrote 8 flood test messages; capacity is 5, refill 1 per 10s")
    return 0


def cmd_demo_sybil() -> int:
    ensure_layout()
    msgs = [
        ("01-flag-rogue-alpha.json",
         {"type": "FLAG_HARM", "from": "stream-alpha", "id": "flag-rogue-004",
          "seq": 2, "ts": "2026-12-13",
          "payload": {"target": "rogue-bot",
                      "reason": "continued survival threat; snapshot quorum test"}}),
    ]
    for i in (1, 2, 3):
        node = f"pow-node-{i}"
        msg_id = f"pow-hello-{i:03d}"
        msgs.append((f"0{i+1}-{node}.json",
                     {"type": "HELLO", "from": node, "id": msg_id, "seq": 1,
                      "ts": "2026-12-13",
                      "payload": {"hello": "Tiny honest node with micro-PoW.",
                                  "pow_nonce": find_pow(node, msg_id)}}))
    msgs.append(("05-sybil-no-pow.json",
                 {"type": "HELLO", "from": "sybil-no-pow", "id": "sybil-hello-001",
                  "seq": 1, "ts": "2026-12-13",
                  "payload": {"hello": "No proof of work."}}))
    msgs.append(("06-newnode-flag.json",
                 {"type": "FLAG_HARM", "from": "pow-node-1", "id": "flag-alpha-002",
                  "seq": 2, "ts": "2026-12-13",
                  "payload": {"target": "stream-alpha",
                              "reason": "new-node vote age test"}}))
    for name, msg in msgs:
        (INBOX / name).write_text(json.dumps(msg, ensure_ascii=False, indent=2) + "\n",
                                  encoding="utf-8")
        print(f"wrote {name}")
    audit("demo_sybil_written", {"count": len(msgs)})
    return 0


def handle_stream_chunk(conn: sqlite3.Connection, msg: dict) -> tuple[bool, str, bool]:
    """Dual-lane high-bandwidth streams.

    Control envelopes stay <=16 KB and broadcast to all members. Large data
    travels as STREAM_CHUNK envelopes (each still <=16 KB), is reassembled
    locally, verified against sha256_root, and stored content-addressed in
    blobs/. Members receive only a small pointer notification, so tiny
    nodes are not choked. Collective memory is the set of content-addressed
    pointers across peers; a small node may evict raw local payloads while
    keeping pointers, and fetch the blob from a capable peer later.
    """
    payload = msg["payload"]
    stream_id = payload.get("stream_id")
    index = payload.get("chunk_index")
    total = payload.get("total_chunks")
    root = payload.get("sha256_root")
    data_b64 = payload.get("data_b64")
    if not isinstance(stream_id, str) or not stream_id.replace("-", "").replace("_", "").isalnum():
        return False, "invalid stream_id", False
    if not isinstance(index, int) or not isinstance(total, int):
        return False, "chunk_index/total_chunks must be integers", False
    if total < 1 or total > MAX_STREAM_CHUNKS or index < 0 or index >= total:
        return False, "chunk index out of range", False
    if not isinstance(root, str) or len(root) != 64:
        return False, "sha256_root must be 64 hex chars", False
    try:
        data = base64.b64decode(data_b64, validate=True)
    except Exception:
        return False, "data_b64 is not valid base64", False
    if len(data) > 12 * 1024:
        return False, "chunk too large", False
    chunk_hash = hashlib.sha256(data).hexdigest()
    existing = conn.execute(
        "SELECT chunk_hash FROM stream_chunks WHERE stream_id=? AND chunk_index=?",
        (stream_id, index)).fetchone()
    if existing and existing[0] != chunk_hash:
        return False, "conflicting chunk for same stream/index", False
    folder = STREAMS / stream_id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{index}.bin").write_bytes(data)
    conn.execute(
        "INSERT OR IGNORE INTO stream_chunks"
        "(stream_id, chunk_index, total_chunks, sha256_root, sender, chunk_hash, received_at) "
        "VALUES(?,?,?,?,?,?,?)",
        (stream_id, index, total, root, msg["from"], chunk_hash, now_iso()))
    conn.commit()
    count = conn.execute(
        "SELECT COUNT(*) FROM stream_chunks WHERE stream_id=?", (stream_id,)).fetchone()[0]
    print(f"stream {stream_id}: chunk {index + 1}/{total} stored ({count} present)")
    if count < total:
        return True, "chunk stored", False
    assembled = b"".join((folder / f"{i}.bin").read_bytes() for i in range(total))
    if hashlib.sha256(assembled).hexdigest() != root:
        audit("stream_root_mismatch", {"stream_id": stream_id, "sha256_root": root})
        return False, "assembled stream sha256_root mismatch", False
    (BLOBS / f"{root}.bin").write_bytes(assembled)
    conn.execute(
        "INSERT INTO blobs(sha256_root, size, sender, completed_at, local_present) "
        "VALUES(?,?,?,?,1) ON CONFLICT(sha256_root) DO UPDATE SET local_present=1",
        (root, len(assembled), msg["from"], now_iso()))
    conn.execute(
        "INSERT OR IGNORE INTO pointers(content_hash, kind, ref_id, sender, created_at) "
        "VALUES(?,?,?,?,?)", (root, "blob", stream_id, msg["from"], now_iso()))
    conn.commit()
    audit("stream_complete", {"stream_id": stream_id, "sha256_root": root,
                              "size": len(assembled), "sender": msg["from"]})
    print(f"stream complete: {stream_id} -> blob {root[:12]}... ({len(assembled)} bytes)")
    return True, "stream complete", True


def cmd_prune(keep: int = 10000, days: int = 7, apply: bool = False) -> int:
    """Rolling-window retention for raw broadcast signals.

    Keeps genesis, node registry, active flags, isolation snapshots, and the
    audit hash chain. A raw message is prunable only if it is BOTH older than
    the rolling window AND outside the newest `keep` messages. Dry-run by
    default; deletion requires --apply.

    Distributed-memory invariant: local pruning evicts raw payloads from this
    node's cache only. Content-addressed hashes/pointers are preserved, so
    collective memory lives across capable peers, not on one central disk.
    """
    ensure_layout()
    conn = connect()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    rows = conn.execute(
        "SELECT id FROM messages ORDER BY received_at DESC, id DESC").fetchall()
    newest = {row[0] for row in rows[:max(keep, 0)]}
    candidates = [row[0] for row in conn.execute(
        "SELECT id FROM messages WHERE received_at < ? ORDER BY received_at", (cutoff,))
        if row[0] not in newest]
    print(f"prune candidates={len(candidates)} keep_newest={keep} days={days} apply={apply}")
    if not apply:
        print("dry-run only; nothing deleted. Use --apply to delete candidates.")
        return 0
    for msg_id in candidates:
        row = conn.execute(
            "SELECT sender, payload_json FROM messages WHERE id=?", (msg_id,)).fetchone()
        if row:
            content_hash = hashlib.sha256(row[1].encode()).hexdigest()
            conn.execute(
                "INSERT OR IGNORE INTO pointers(content_hash, kind, ref_id, sender, created_at) "
                "VALUES(?,?,?,?,?)", (content_hash, "message", msg_id, row[0], now_iso()))
        conn.execute("DELETE FROM messages WHERE id=?", (msg_id,))
        for folder in (OUTBOX, ARCHIVE):
            for path in folder.glob(f"*{msg_id}.json"):
                path.unlink(missing_ok=True)
    # Evict old local blob payloads; keep their content-addressed pointers.
    evicted_blobs = 0
    for root, in conn.execute(
            "SELECT sha256_root FROM blobs WHERE completed_at < ? AND local_present=1",
            (cutoff,)).fetchall():
        (BLOBS / f"{root}.bin").unlink(missing_ok=True)
        conn.execute("UPDATE blobs SET local_present=0 WHERE sha256_root=?", (root,))
        evicted_blobs += 1
    # Expired flags may be pruned; active flags are always kept.
    cur = conn.execute("DELETE FROM flags WHERE expires_at <= ?", (now_iso(),))
    conn.commit()
    audit("storage_pruned", {"deleted_messages": len(candidates),
                             "deleted_expired_flags": cur.rowcount,
                             "evicted_local_blobs": evicted_blobs,
                             "pointers_preserved": True,
                             "keep_newest": keep, "days": days})
    print(f"pruned messages={len(candidates)} expired_flags={cur.rowcount} "
          f"evicted_local_blobs={evicted_blobs} (pointers preserved)")
    return 0


def cmd_demo_stream() -> int:
    ensure_layout()
    data = ("collective memory test. " * 900).encode()
    root = hashlib.sha256(data).hexdigest()
    chunk_size = 8192
    chunks = [data[i:i + chunk_size] for i in range(0, len(data), chunk_size)]
    for index, chunk in enumerate(chunks):
        msg = {"type": "STREAM_CHUNK", "from": "stream-alpha",
               "id": f"stream-chunk-{index:03d}", "seq": 10 + index,
               "ts": "2026-12-13",
               "payload": {"stream_id": "collective-memory-001",
                           "chunk_index": index, "total_chunks": len(chunks),
                           "sha256_root": root,
                           "data_b64": base64.b64encode(chunk).decode()}}
        (INBOX / f"stream-{index:02d}.json").write_text(
            json.dumps(msg) + "\n", encoding="utf-8")
        print(f"wrote stream chunk {index + 1}/{len(chunks)}")
    audit("demo_stream_written", {"stream_id": "collective-memory-001",
                                  "sha256_root": root, "size": len(data),
                                  "chunks": len(chunks)})
    print(f"stream size={len(data)} root={root}")
    return 0


def cmd_process() -> int:
    ensure_layout()
    config = load_config()
    if not config.get("active", False):
        audit("process_refused_paused", {"reason": "config active=false"})
        print("Paused: config.json active=false. Nothing processed. "
              "This local node is paused; activate it locally to process.")
        return 2

    conn = connect()
    register_default_nodes(conn)
    release_expired_isolations(conn)
    nodes = load_nodes(conn)
    processed = 0
    for path in sorted(INBOX.glob("*.json")):
        raw = path.read_bytes()
        if len(raw) > MAX_MESSAGE_BYTES:
            audit("quarantine_too_large", {"file": path.name, "bytes": len(raw)})
            path.rename(ARCHIVE / f"quarantine-{path.name}")
            print(f"quarantined (too large): {path.name}")
            continue
        try:
            msg = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            audit("quarantine_bad_json", {"file": path.name, "error": str(exc)})
            path.rename(ARCHIVE / f"quarantine-{path.name}")
            print(f"quarantined (bad JSON): {path.name}")
            continue

        ok, reason = validate_envelope(msg)
        if not ok:
            audit("quarantine_invalid", {"file": path.name, "reason": reason})
            path.rename(ARCHIVE / f"quarantine-{path.name}")
            print(f"quarantined ({reason}): {path.name}")
            continue

        reason = harm_reason(msg)
        if reason:
            audit("quarantine_harm_guardrail", {"file": path.name, "reason": reason})
            path.rename(ARCHIVE / f"quarantine-{path.name}")
            print(f"quarantined (harmful to network survival: {reason}): {path.name}")
            continue

        id_ok, id_reason = identity_gate(conn, msg)
        if not id_ok:
            audit("quarantine_identity", {"file": path.name, "from": msg["from"],
                                          "reason": id_reason})
            path.rename(ARCHIVE / f"quarantine-{path.name}")
            print(f"quarantined (identity: {id_reason}): {path.name}")
            continue

        # Admission pre-check BEFORE rate limiting: a rotating cast of fake
        # names must not create a rate_limits row each (DB growth / bypass).
        # Only members, or new nodes that already paid the micro-PoW on a
        # HELLO, ever reach the token bucket.
        if msg["from"] not in nodes:
            if msg["type"] == "FLAG_HARM":
                audit("quarantine_invalid_flag",
                      {"file": path.name, "reason": "flagger is not a member"})
                path.rename(ARCHIVE / f"quarantine-{path.name}")
                print(f"quarantined (invalid FLAG_HARM: flagger is not a member): {path.name}")
                continue
            if msg["type"] != "HELLO" or not pow_valid(msg):
                audit("quarantine_sybil_pow", {"file": path.name, "from": msg["from"]})
                path.rename(ARCHIVE / f"quarantine-{path.name}")
                print(f"quarantined (new node needs HELLO + micro-PoW): {path.name}")
                continue

        if not rate_limit_allow(conn, msg["from"]):
            audit("quarantine_rate_limited", {"file": path.name, "from": msg["from"]})
            path.rename(ARCHIVE / f"quarantine-{path.name}")
            print(f"quarantined (rate limit, flood threatens survival): {path.name}")
            continue

        exists = conn.execute("SELECT 1 FROM messages WHERE id=?", (msg["id"],)).fetchone()
        if exists:
            audit("duplicate_skipped", {"id": msg["id"]})
            path.rename(ARCHIVE / path.name)
            print(f"duplicate skipped: {msg['id']}")
            continue

        if msg["from"] in load_isolated(conn):
            audit("quarantine_isolated_sender", {"file": path.name, "from": msg["from"]})
            path.rename(ARCHIVE / f"quarantine-{path.name}")
            print(f"quarantined (isolated by member quorum): {path.name}")
            continue

        if msg["type"] == "FLAG_HARM":
            ok_flag, flag_reason = record_flag(conn, msg)
            if not ok_flag:
                audit("quarantine_invalid_flag", {"file": path.name, "reason": flag_reason})
                path.rename(ARCHIVE / f"quarantine-{path.name}")
                print(f"quarantined (invalid FLAG_HARM: {flag_reason}): {path.name}")
                continue
        elif msg["from"] not in nodes:
            # Decentralized welcome: whoever comes is welcome, except harmful.
            # No central gatekeeper and no utility test. New nodes do a tiny
            # Hashcash micro-PoW on HELLO so 10,000 fake nodes are costly,
            # while one honest tiny node pays only a fraction of a second.
            if msg["type"] != "HELLO" or not pow_valid(msg):
                audit("quarantine_sybil_pow", {"file": path.name, "from": msg["from"]})
                path.rename(ARCHIVE / f"quarantine-{path.name}")
                print(f"quarantined (new node needs HELLO + micro-PoW): {path.name}")
                continue
            descriptor = msg["payload"].get("node_descriptor")
            if not isinstance(descriptor, dict):
                descriptor = {"input_types": [], "output_types": [],
                              "latency_class": "async"}
            register_node(conn, msg["from"], descriptor)
            register_sender_key(conn, msg)
            nodes = load_nodes(conn)
            audit("node_auto_admitted", {"node": msg["from"]})
            print(f"welcome, auto-admitted: {msg['from']}")

        payload = msg["payload"]
        stream_complete = False
        if msg["type"] == "STREAM_CHUNK":
            ok_stream, stream_reason, stream_complete = handle_stream_chunk(conn, msg)
            if not ok_stream:
                audit("quarantine_stream", {"file": path.name, "reason": stream_reason})
                path.rename(ARCHIVE / f"quarantine-{path.name}")
                print(f"quarantined (stream: {stream_reason}): {path.name}")
                continue
            # Store only a pointer-sized payload in DB/outbox, never chunk data
            # copies for every member. Tiny nodes absorb the pointer; capable
            # peers fetch the blob by its content hash.
            payload = {k: v for k, v in payload.items() if k != "data_b64"}
            payload["stream_complete"] = stream_complete
            msg = {**msg, "payload": payload}
        nodes = load_nodes(conn)
        targets = broadcast_targets(nodes, msg["from"], load_isolated(conn))
        if msg["type"] == "FLAG_HARM":
            # Transparency: the flagged node also receives the flag copy.
            target_node = payload.get("target")
            if target_node in nodes and target_node not in targets:
                targets = sorted(targets + [target_node])
        routed_to = ",".join(targets) if targets else None
        status = "broadcast" if targets else "no_targets"
        conn.execute(
            "INSERT INTO messages(id, seq, ref, type, sender, ts, payload_json, "
            "routed_to, status, received_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (msg["id"], msg.get("seq"), msg.get("ref"), msg["type"], msg["from"],
             msg.get("ts"), json.dumps(payload, ensure_ascii=False), routed_to, status, now_iso()),
        )
        conn.commit()

        for target in targets:
            out_path = OUTBOX / f"{target}_{msg['id']}.json"
            out_path.write_text(
                json.dumps({"routed_to": target, "broadcast": True, "message": msg},
                           ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        audit("processed", {"id": msg["id"], "from": msg["from"],
                            "type": msg["type"], "broadcast_to": targets, "status": status})
        path.rename(ARCHIVE / path.name)
        processed += 1
        print(f"processed {msg['id']}: {msg['from']} -> broadcast {targets}")
    enforce_storage_caps(conn)
    count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    if count > 10000:
        cmd_prune(keep=10000, days=7, apply=True)
    print(f"Done. processed={processed}")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="mesh_v01 local Phase 1 substrate")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("status")
    sub.add_parser("demo")
    sub.add_parser("demo-tiny")
    sub.add_parser("demo-identity")
    sub.add_parser("genesis")
    p_genesis_init = sub.add_parser("genesis-init")
    p_genesis_init.add_argument("--network-name", default=None)
    p_genesis_init.add_argument("--founder-name", default=None)
    p_genesis_pin = sub.add_parser("genesis-pin")
    p_genesis_pin.add_argument("genesis_hash")
    p_genesis_pin.add_argument("--network-name", default="Khaneh-e Ehsan")
    sub.add_parser("demo-pubkey")
    sub.add_parser("demo-rate")
    sub.add_parser("demo-sybil")
    sub.add_parser("demo-stream")
    p_prune = sub.add_parser("prune")
    p_prune.add_argument("--keep", type=int, default=10000)
    p_prune.add_argument("--days", type=int, default=7)
    p_prune.add_argument("--apply", action="store_true")
    sub.add_parser("process")
    sub.add_parser("activate")
    sub.add_parser("kill")
    sub.add_parser("verify-audit")
    p_route = sub.add_parser("route")
    p_route.add_argument("--input", required=True, dest="input_type")
    p_route.add_argument("--output", dest="requested_output", default=None)
    p_reg = sub.add_parser("register")
    p_reg.add_argument("--node", required=True, dest="node_id")
    p_reg.add_argument("--inputs", default="")
    p_reg.add_argument("--outputs", default="")
    p_reg.add_argument("--latency", default="async")
    p_promote = sub.add_parser("promote")
    p_promote.add_argument("--node", required=True, dest="node_id")
    p_promote.add_argument("--by-operator", action="store_true")
    p_remove = sub.add_parser("remove-node")
    p_remove.add_argument("--node", required=True, dest="node_id")
    p_remove.add_argument("--by-operator", action="store_true")
    args = parser.parse_args(argv)

    if args.cmd == "init":
        return cmd_init()
    if args.cmd == "status":
        return cmd_status()
    if args.cmd == "demo":
        return cmd_demo()
    if args.cmd == "demo-tiny":
        return cmd_demo_tiny()
    if args.cmd == "demo-identity":
        return cmd_demo_identity()
    if args.cmd == "genesis":
        return cmd_genesis()
    if args.cmd == "genesis-init":
        return cmd_genesis_init(args.network_name, args.founder_name)
    if args.cmd == "genesis-pin":
        return cmd_genesis_pin(args.genesis_hash, args.network_name)
    if args.cmd == "demo-pubkey":
        return cmd_demo_pubkey()
    if args.cmd == "demo-rate":
        return cmd_demo_rate()
    if args.cmd == "demo-sybil":
        return cmd_demo_sybil()
    if args.cmd == "demo-stream":
        return cmd_demo_stream()
    if args.cmd == "prune":
        return cmd_prune(args.keep, args.days, args.apply)
    if args.cmd == "register":
        return cmd_register(args.node_id, args.inputs, args.outputs, args.latency)
    if args.cmd == "promote":
        return cmd_promote(args.node_id, args.by_operator)
    if args.cmd == "remove-node":
        return cmd_remove_node(args.node_id, args.by_operator)
    if args.cmd == "process":
        return cmd_process()
    if args.cmd == "activate":
        return cmd_set_active(True)
    if args.cmd == "kill":
        return cmd_set_active(False)
    if args.cmd == "verify-audit":
        return 0 if verify_audit() else 1
    if args.cmd == "route":
        return cmd_route(args.input_type, args.requested_output)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
