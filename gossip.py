#!/usr/bin/env python3
"""
gossip.py — Phase 3 gossip & replication for Khaneh-e Ehsan.

Design: gossip anti-entropy replication; audit note:
GET /peers returns at most 16 active peer records.

Safety posture:
- Disabled by default. Every entry point here refuses unless config.json
  has BOTH active=true (existing kill-switch) and gossip_enabled=true.
  Enabling gossip is a separate, explicit operator decision.
- No new crypto. Envelope and peer-record signatures are Ed25519 via the
  existing OpenSSL helpers in mesh.py; verification reuses
  validate_envelope / harm_reason / identity_gate / pow_valid /
  rate_limit_allow / record_flag, i.e. the same pipeline as POST /emit.
- Envelopes keep their ORIGINAL sender signature. Relay metadata is
  never trusted for identity, ordering, or governance.
- Peer records are self-signed and expiring; unsigned or invented URLs
  are never stored. Outbound fetch URLs pass an SSRF guard (https only,
  no loopback/private/link-local/metadata hosts, no redirects, timeout
  and size caps, known paths only).
- v1 is manual seed peers only (config gossip_seed_peers). No automatic
  peer exchange yet.
- Payloads are data only and are never executed. Nothing here messages
  humans, spends money, or opens a port by itself.
"""

import hashlib
import ipaddress
import json
import socket
import sqlite3
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import mesh

MAX_PEERS_RESPONSE = 16          # lightweight on mobile
MAX_BATCH_ENVELOPES = 50
MAX_BATCH_BYTES = 256 * 1024
MAX_DIGEST_IDS = 1000
MAX_DIGEST_RESPONSE_ENVELOPES = 50
PEER_RECORD_TTL_DAYS = 7
FETCH_TIMEOUT_SEC = 10
FETCH_MAX_BYTES = 256 * 1024
KNOWN_FETCH_PATHS = {
    "/llms.txt", "/.well-known/agent.json", "/nodes", "/stream",
    "/peers", "/gossip/sync", "/gossip/digest",
}
BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal"}


# --------------------------------------------------------------------------
# Config / kill-switch
# --------------------------------------------------------------------------

def gossip_enabled() -> bool:
    """Fail closed: gossip needs active=true AND gossip_enabled=true."""
    config = mesh.load_config()
    return bool(config.get("active", False)
                and config.get("gossip_enabled", False))


# --------------------------------------------------------------------------
# Storage (additive migration; safe on existing DBs)
# --------------------------------------------------------------------------

def ensure_gossip_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS gossip_envelopes (
            id TEXT PRIMARY KEY,
            canonical_hash TEXT NOT NULL,
            sender TEXT NOT NULL,
            seq INTEGER,
            type TEXT NOT NULL,
            envelope_json TEXT NOT NULL,
            status TEXT NOT NULL,
            received_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS gossip_quarantine (
            id TEXT NOT NULL,
            canonical_hash TEXT NOT NULL,
            envelope_json TEXT NOT NULL,
            reason TEXT NOT NULL,
            received_at TEXT NOT NULL,
            PRIMARY KEY (id, canonical_hash)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS peer_records (
            node TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            endpoint_url TEXT NOT NULL,
            genesis_hash TEXT NOT NULL,
            seq INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            record_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def canonical_hash(msg: dict) -> str:
    """Hash of the signed canonical form (signature fields excluded)."""
    return hashlib.sha256(mesh._canonical(msg)).hexdigest()


def local_genesis_hash(conn: sqlite3.Connection) -> str | None:
    """Genesis hash from DB record, else computed like mesh.cmd_genesis."""
    try:
        row = conn.execute("SELECT hash FROM genesis WHERE id=1").fetchone()
    except sqlite3.Error:
        row = None
    if row:
        return row[0]
    if mesh.GENESIS_PATH.exists():
        try:
            content = json.loads(mesh.GENESIS_PATH.read_text(encoding="utf-8"))
            content.pop("genesis_hash", None)
            canonical = json.dumps(content, ensure_ascii=False, sort_keys=True)
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        except Exception:
            return None
    return None


def _quarantine(conn: sqlite3.Connection, msg: dict, reason: str) -> None:
    ensure_gossip_tables(conn)
    conn.execute(
        "INSERT OR IGNORE INTO gossip_quarantine"
        "(id, canonical_hash, envelope_json, reason, received_at) "
        "VALUES(?,?,?,?,?)",
        (str(msg.get("id", "unknown"))[:64], canonical_hash(msg)
         if isinstance(msg, dict) else "invalid",
         json.dumps(msg, ensure_ascii=False)[:mesh.MAX_MESSAGE_BYTES],
         reason[:256], mesh.now_iso()),
    )
    conn.commit()


# --------------------------------------------------------------------------
# Peer records + SSRF guard
# --------------------------------------------------------------------------

def validate_peer_url(url: object) -> tuple[bool, str]:
    """SSRF guard for peer endpoint URLs. No DNS lookup here (see fetch)."""
    if not isinstance(url, str) or len(url) > 512:
        return False, "endpoint_url must be a short string"
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "endpoint_url unparseable"
    if parsed.scheme != "https":
        return False, "endpoint_url must be https"
    if parsed.username or parsed.password:
        return False, "endpoint_url must not carry credentials"
    host = (parsed.hostname or "").lower()
    if not host or host in BLOCKED_HOSTNAMES or host.endswith(".localhost"):
        return False, "endpoint host blocked"
    if parsed.port not in (None, 443):
        return False, "endpoint port must be 443"
    if parsed.path not in ("", "/"):
        return False, "endpoint_url must be an origin, not a path"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
            ip.is_loopback or ip.is_private or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
        return False, "endpoint IP is not public"
    return True, "ok"


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def verify_peer_record(conn: sqlite3.Connection,
                       record: object) -> tuple[bool, str]:
    """A peer record must be self-signed by the peer's own key."""
    if not isinstance(record, dict):
        return False, "peer record must be an object"
    node = record.get("node")
    if not isinstance(node, str) or not mesh.SAFE_ID_RE.match(node):
        return False, "peer record node must be a safe id"
    ok, reason = validate_peer_url(record.get("endpoint_url"))
    if not ok:
        return False, reason
    seq = record.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        return False, "peer record seq must be a non-negative integer"
    expires = _parse_iso(record.get("expires_at"))
    if expires is None:
        return False, "peer record expires_at must be ISO time"
    if expires <= datetime.now(timezone.utc):
        return False, "peer record expired"
    genesis = local_genesis_hash(conn)
    if genesis is not None and record.get("genesis_hash") != genesis:
        return False, "peer record genesis mismatch"
    # Key: the record may carry its public key (self-announcement), or the
    # key must already be registered locally. Fingerprint must match.
    pem = record.get("public_key_pem")
    if not (isinstance(pem, str) and "BEGIN PUBLIC KEY" in pem
            and len(pem) <= 2000):
        row = conn.execute(
            "SELECT public_key_pem FROM pubkeys WHERE node_id=?",
            (node,)).fetchone()
        if not row:
            return False, "peer record has no verifiable public key"
        pem = row[0]
    fingerprint = hashlib.sha256(pem.encode()).hexdigest()
    if record.get("public_key_fingerprint") != fingerprint:
        return False, "peer record fingerprint does not match its key"
    # Signature covers the record without signature fields, same canonical
    # form as envelopes. verify_ed25519_with_pem expects sig_ed25519.
    ok, reason = mesh.verify_ed25519_with_pem(pem, record)
    if not ok:
        return False, f"peer record signature: {reason}"
    return True, "ok"


def add_peer_record(conn: sqlite3.Connection,
                    record: dict) -> tuple[bool, str]:
    """Store a verified, self-signed peer record (manual seed peers v1)."""
    ensure_gossip_tables(conn)
    ok, reason = verify_peer_record(conn, record)
    if not ok:
        return False, reason
    existing = conn.execute(
        "SELECT seq, record_json FROM peer_records WHERE node=?",
        (record["node"],)).fetchone()
    if existing:
        if record["seq"] < existing[0]:
            return False, "peer record seq older than stored record"
        if record["seq"] == existing[0]:
            if json.loads(existing[1]) == record:
                return True, "duplicate"
            return False, "peer record seq conflict"
    conn.execute(
        "INSERT INTO peer_records(node, fingerprint, endpoint_url, "
        "genesis_hash, seq, expires_at, record_json, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(node) DO UPDATE SET "
        "fingerprint=excluded.fingerprint, "
        "endpoint_url=excluded.endpoint_url, "
        "genesis_hash=excluded.genesis_hash, seq=excluded.seq, "
        "expires_at=excluded.expires_at, record_json=excluded.record_json, "
        "updated_at=excluded.updated_at",
        (record["node"], record["public_key_fingerprint"],
         record["endpoint_url"], record["genesis_hash"], record["seq"],
         record["expires_at"], json.dumps(record, ensure_ascii=False),
         mesh.now_iso()),
    )
    conn.commit()
    mesh.audit("gossip_peer_record_stored",
               {"node": record["node"], "seq": record["seq"]})
    return True, "stored"


def load_seed_peers(conn: sqlite3.Connection) -> list[dict]:
    """Manual seed peers from config gossip_seed_peers, each verified."""
    results = []
    for record in mesh.load_config().get("gossip_seed_peers", []) or []:
        if isinstance(record, dict):
            ok, reason = add_peer_record(conn, record)
            results.append({"node": record.get("node"), "ok": ok,
                            "reason": reason})
    return results


def list_peers(conn: sqlite3.Connection,
               limit: int = MAX_PEERS_RESPONSE) -> list[dict]:
    """Active peer records only, capped at 16."""
    ensure_gossip_tables(conn)
    limit = max(0, min(int(limit), MAX_PEERS_RESPONSE))
    rows = conn.execute(
        "SELECT record_json FROM peer_records WHERE expires_at > ? "
        "ORDER BY node LIMIT ?",
        (mesh.now_iso(), limit)).fetchall()
    return [json.loads(r[0]) for r in rows]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # never follow redirects from a peer


def fetch_peer_json(endpoint_url: str, path: str,
                    body: dict | None = None) -> tuple[int, dict]:
    """Outbound fetch to a peer, SSRF-guarded. Not used by tests offline.

    Resolves the hostname and rejects non-public addresses before
    connecting. Residual risk: DNS rebinding between resolve and connect
    (TOCTOU) — noted in the report; a pinned-IP transport is future work.
    """
    ok, reason = validate_peer_url(endpoint_url)
    if not ok:
        return 400, {"error": reason}
    if path not in KNOWN_FETCH_PATHS:
        return 400, {"error": "path not in known peer paths"}
    host = urlparse(endpoint_url).hostname or ""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        return 502, {"error": f"peer DNS failed: {exc}"}
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_loopback or ip.is_private or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            return 400, {"error": "peer resolves to a non-public address"}
    data = None
    headers = {"Accept": "application/json",
               "ngrok-skip-browser-warning": "true"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(endpoint_url.rstrip("/") + path, data=data,
                                 headers=headers,
                                 method="POST" if data else "GET")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=FETCH_TIMEOUT_SEC) as resp:
            raw = resp.read(FETCH_MAX_BYTES + 1)
            if len(raw) > FETCH_MAX_BYTES:
                return 502, {"error": "peer response too large"}
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": f"peer HTTP {exc.code}"}
    except Exception as exc:
        return 502, {"error": f"peer fetch failed: {exc}"}


# --------------------------------------------------------------------------
# Envelope absorb pipeline (same checks as POST /emit + cmd_process)
# --------------------------------------------------------------------------

def record_local_envelope(conn: sqlite3.Connection, msg: dict) -> None:
    """Remember a locally accepted signed envelope so peers can sync it.

    Called by http_node after acceptance. Additive only; the messages
    table does not store signatures, so without this store a node could
    not replicate envelopes it accepted directly.
    """
    ensure_gossip_tables(conn)
    conn.execute(
        "INSERT OR IGNORE INTO gossip_envelopes"
        "(id, canonical_hash, sender, seq, type, envelope_json, status, "
        "received_at) VALUES(?,?,?,?,?,?,?,?)",
        (msg["id"], canonical_hash(msg), msg["from"], msg.get("seq"),
         msg["type"], json.dumps(msg, ensure_ascii=False), "accepted",
         mesh.now_iso()),
    )
    conn.commit()


def absorb_envelope(conn: sqlite3.Connection, msg: object,
                    relay_peer: str | None = None) -> dict:
    """Absorb one gossiped envelope. Returns per-envelope status dict.

    Statuses: accepted / duplicate / quarantined / refused.
    Caller must have checked gossip_enabled() and genesis handshake.
    """
    if not isinstance(msg, dict):
        return {"id": None, "status": "refused", "reason": "not an object"}
    msg_id = msg.get("id") if isinstance(msg.get("id"), str) else None
    raw_len = len(json.dumps(msg, ensure_ascii=False).encode("utf-8"))
    if raw_len > mesh.MAX_MESSAGE_BYTES:
        return {"id": msg_id, "status": "refused",
                "reason": "envelope too large"}
    ok, reason = mesh.validate_envelope(msg)
    if not ok:
        return {"id": msg_id, "status": "refused", "reason": reason}
    ensure_gossip_tables(conn)
    mesh.register_default_nodes(conn)
    mesh.release_expired_isolations(conn)
    chash = canonical_hash(msg)

    # Dedup / conflict before rate limiting: replays cost nothing and
    # never re-broadcast.
    existing = conn.execute(
        "SELECT canonical_hash, envelope_json, status FROM gossip_envelopes "
        "WHERE id=?", (msg["id"],)).fetchone()
    if existing:
        if existing[0] == chash:
            return {"id": msg["id"], "status": "duplicate",
                    "reason": "already absorbed"}
        # Same id, different content: quarantine both copies as evidence.
        _quarantine(conn, json.loads(existing[1]),
                    "same-id conflict: earlier copy")
        _quarantine(conn, msg, "same-id conflict: conflicting copy")
        conn.execute(
            "UPDATE gossip_envelopes SET status='conflict' WHERE id=?",
            (msg["id"],))
        conn.commit()
        mesh.audit("gossip_id_conflict",
                   {"id": msg["id"], "from": msg["from"]})
        _flag_conflict_signer(conn, msg)
        return {"id": msg["id"], "status": "quarantined",
                "reason": "same id, different hash; both copies quarantined"}
    if conn.execute("SELECT 1 FROM messages WHERE id=?",
                    (msg["id"],)).fetchone():
        # Accepted locally before gossip store existed. Record it now so
        # future replays dedup by hash; do not re-broadcast.
        record_local_envelope(conn, msg)
        return {"id": msg["id"], "status": "duplicate",
                "reason": "already in messages"}

    reason = mesh.harm_reason(msg)
    if reason:
        _quarantine(conn, msg, f"harm guardrail: {reason}")
        return {"id": msg["id"], "status": "quarantined", "reason": reason}

    ok, reason = mesh.identity_gate(conn, msg)
    if not ok:
        return {"id": msg["id"], "status": "refused", "reason": reason}

    nodes = mesh.load_nodes(conn)
    if msg["from"] not in nodes:
        if msg["type"] == "FLAG_HARM":
            _quarantine(conn, msg, "flagger is not a member")
            return {"id": msg["id"], "status": "quarantined",
                    "reason": "flagger is not a member"}
        if msg["type"] != "HELLO" or not mesh.pow_valid(msg):
            _quarantine(conn, msg, "new node needs HELLO + micro-PoW")
            return {"id": msg["id"], "status": "quarantined",
                    "reason": "new node needs HELLO + micro-PoW"}

    # Relay-peer limiting is per batch (in handle_sync), not per envelope:
    # a legitimate 50-envelope catch-up batch must not die at envelope 6.
    # Per-original-sender limiting below still stops a flooding sender.
    if not mesh.rate_limit_allow(conn, msg["from"]):
        _quarantine(conn, msg, "rate limit, flood threatens survival")
        return {"id": msg["id"], "status": "quarantined",
                "reason": "rate limit, flood threatens survival"}

    if msg["from"] in mesh.load_isolated(conn):
        _quarantine(conn, msg, "isolated by member quorum")
        return {"id": msg["id"], "status": "quarantined",
                "reason": "isolated by member quorum"}

    if msg["type"] == "FLAG_HARM":
        ok_flag, flag_reason = mesh.record_flag(conn, msg)
        if not ok_flag:
            _quarantine(conn, msg, f"invalid FLAG_HARM: {flag_reason}")
            return {"id": msg["id"], "status": "quarantined",
                    "reason": flag_reason}
    elif msg["from"] not in nodes:
        descriptor = msg["payload"].get("node_descriptor")
        if not isinstance(descriptor, dict):
            descriptor = {"input_types": [], "output_types": [],
                          "latency_class": "async"}
        mesh.register_node(conn, msg["from"], descriptor)
        mesh.register_sender_key(conn, msg)
        nodes = mesh.load_nodes(conn)
        mesh.audit("node_auto_admitted_via_gossip", {"node": msg["from"]})

    payload = msg["payload"]
    stored_msg = msg
    if msg["type"] == "STREAM_CHUNK":
        ok_stream, stream_reason, stream_complete = \
            mesh.handle_stream_chunk(conn, msg)
        if not ok_stream:
            _quarantine(conn, msg, f"stream: {stream_reason}")
            return {"id": msg["id"], "status": "quarantined",
                    "reason": stream_reason}
        payload = {k: v for k, v in payload.items() if k != "data_b64"}
        payload["stream_complete"] = stream_complete
        stored_msg = {**msg, "payload": payload}

    nodes = mesh.load_nodes(conn)
    targets = mesh.broadcast_targets(nodes, msg["from"],
                                     mesh.load_isolated(conn))
    if msg["type"] == "FLAG_HARM":
        target_node = payload.get("target")
        if target_node in nodes and target_node not in targets:
            targets = sorted(targets + [target_node])
    status = "broadcast" if targets else "no_targets"
    conn.execute(
        "INSERT INTO messages(id, seq, ref, type, sender, ts, payload_json, "
        "routed_to, status, received_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (msg["id"], msg.get("seq"), msg.get("ref"), msg["type"], msg["from"],
         msg.get("ts"), json.dumps(payload, ensure_ascii=False),
         ",".join(targets) if targets else None, status, mesh.now_iso()),
    )
    conn.execute(
        "INSERT INTO gossip_envelopes"
        "(id, canonical_hash, sender, seq, type, envelope_json, status, "
        "received_at) VALUES(?,?,?,?,?,?,?,?)",
        (msg["id"], chash, msg["from"], msg.get("seq"), msg["type"],
         json.dumps(msg, ensure_ascii=False), "accepted", mesh.now_iso()),
    )
    conn.commit()
    for target in targets:
        out_path = mesh.OUTBOX / f"{target}_{msg['id']}.json"
        out_path.write_text(
            json.dumps({"routed_to": target, "broadcast": True,
                        "message": stored_msg},
                       ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
    mesh.audit("gossip_absorbed",
               {"id": msg["id"], "from": msg["from"],
                "relay_peer": relay_peer, "broadcast_to": targets})
    return {"id": msg["id"], "status": "accepted",
            "broadcast_to": targets}


def _flag_conflict_signer(conn: sqlite3.Connection, msg: dict) -> None:
    """Flag a same-id conflict signer if a local flagger identity is set.

    Without config gossip_node_name there is no honest local flagger, so
    we quarantine + audit only instead of inventing a flagger.
    """
    flagger = mesh.load_config().get("gossip_node_name")
    nodes = mesh.load_nodes(conn)
    if (isinstance(flagger, str) and flagger in nodes
            and msg["from"] in nodes and flagger != msg["from"]):
        mesh.record_flag(conn, {
            "type": "FLAG_HARM", "from": flagger,
            "id": f"conflict-{canonical_hash(msg)[:16]}",
            "payload": {"target": msg["from"],
                        "reason": "same message id with different hash "
                                  "seen via gossip"},
        })


# --------------------------------------------------------------------------
# Sync + digest (anti-entropy)
# --------------------------------------------------------------------------

def _genesis_check(conn: sqlite3.Connection,
                   claimed: object) -> tuple[bool, str]:
    genesis = local_genesis_hash(conn)
    if genesis is None:
        return False, "local genesis unknown; refusing to sync"
    if claimed != genesis:
        return False, "genesis mismatch; different network, not merging"
    return True, "ok"


def handle_sync(conn: sqlite3.Connection, body: object,
                raw_len: int = 0) -> tuple[int, dict]:
    """POST /gossip/sync handler logic. Returns (http_status, obj)."""
    if not gossip_enabled():
        return 503, {"error": "gossip disabled (kill-switch)"}
    if raw_len > MAX_BATCH_BYTES:
        return 413, {"error": "gossip batch too large",
                     "max_bytes": MAX_BATCH_BYTES}
    if not isinstance(body, dict):
        return 400, {"error": "body must be an object"}
    ok, reason = _genesis_check(conn, body.get("genesis_hash"))
    if not ok:
        return 409, {"error": reason}
    envelopes = body.get("envelopes")
    if not isinstance(envelopes, list):
        return 400, {"error": "envelopes must be a list"}
    if len(envelopes) > MAX_BATCH_ENVELOPES:
        return 413, {"error": "too many envelopes in batch",
                     "max_envelopes": MAX_BATCH_ENVELOPES}
    total = len(json.dumps(envelopes, ensure_ascii=False).encode("utf-8"))
    if total > MAX_BATCH_BYTES:
        return 413, {"error": "gossip batch too large",
                     "max_bytes": MAX_BATCH_BYTES}
    relay_peer = body.get("from_peer")
    if not (isinstance(relay_peer, str)
            and mesh.SAFE_ID_RE.match(relay_peer)):
        relay_peer = None
    if relay_peer and not mesh.rate_limit_allow(conn, f"gossip:{relay_peer}"):
        return 429, {"error": "relay peer rate limit"}
    # HELLOs first, so a new key introduced in this batch can verify its
    # own later envelopes; then (sender, seq) order, no wall clock.
    def sort_key(env):
        if not isinstance(env, dict):
            return (2, "", 0, "")
        return (0 if env.get("type") == "HELLO" else 1,
                str(env.get("from", "")),
                env.get("seq") if isinstance(env.get("seq"), int) else 0,
                str(env.get("id", "")))
    results = [absorb_envelope(conn, env, relay_peer=relay_peer)
               for env in sorted(envelopes, key=sort_key)]
    return 200, {"genesis_hash": local_genesis_hash(conn),
                 "results": results}


def merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return hashlib.sha256(b"").hexdigest()
    level = sorted(hashes)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            pair = level[i] + (level[i + 1] if i + 1 < len(level)
                               else level[i])
            nxt.append(hashlib.sha256(pair.encode()).hexdigest())
        level = nxt
    return level[0]


def local_digest(conn: sqlite3.Connection,
                 include_ids: bool = True) -> dict:
    ensure_gossip_tables(conn)
    rows = conn.execute(
        "SELECT id, canonical_hash, sender, seq FROM gossip_envelopes "
        "WHERE status='accepted' ORDER BY sender, seq, id").fetchall()
    per_sender: dict[str, dict] = {}
    for _id, _hash, sender, seq in rows:
        entry = per_sender.setdefault(sender, {"max_seq": None, "count": 0})
        entry["count"] += 1
        if isinstance(seq, int):
            entry["max_seq"] = (seq if entry["max_seq"] is None
                                else max(entry["max_seq"], seq))
    digest = {
        "genesis_hash": local_genesis_hash(conn),
        "count": len(rows),
        "per_sender": per_sender,
        "merkle_root": merkle_root([r[1] for r in rows]),
    }
    if include_ids:
        digest["ids"] = [r[0] for r in rows][:MAX_DIGEST_IDS]
        digest["ids_truncated"] = len(rows) > MAX_DIGEST_IDS
    return digest


def fetch_envelopes(conn: sqlite3.Connection, ids: list) -> list[dict]:
    """Envelopes by id, capped, in (sender, seq) order."""
    ensure_gossip_tables(conn)
    wanted = [i for i in ids[:MAX_DIGEST_RESPONSE_ENVELOPES]
              if isinstance(i, str) and mesh.SAFE_ID_RE.match(i)]
    if not wanted:
        return []
    marks = ",".join("?" for _ in wanted)
    rows = conn.execute(
        f"SELECT envelope_json FROM gossip_envelopes "
        f"WHERE status='accepted' AND id IN ({marks}) "
        f"ORDER BY sender, seq, id", wanted).fetchall()
    envelopes, total = [], 0
    for (raw,) in rows:
        total += len(raw.encode("utf-8"))
        if total > MAX_BATCH_BYTES:
            break
        envelopes.append(json.loads(raw))
    return envelopes


def plan_missing(local: dict, remote: dict) -> list[str]:
    """Ids the remote digest has that local lacks (digest-before-data)."""
    local_ids = set(local.get("ids") or [])
    return [i for i in (remote.get("ids") or []) if i not in local_ids]


def handle_digest(conn: sqlite3.Connection,
                  body: object) -> tuple[int, dict]:
    """POST /gossip/digest: handshake + digest exchange + missing data.

    Body: {genesis_hash, digest:{ids:[...]}, want_ids:[...]}
    Reply: local digest, ids we lack (capped), and envelopes the caller
    lacks or explicitly wants (capped) — push only what is missing.
    """
    if not gossip_enabled():
        return 503, {"error": "gossip disabled (kill-switch)"}
    if not isinstance(body, dict):
        return 400, {"error": "body must be an object"}
    ok, reason = _genesis_check(conn, body.get("genesis_hash"))
    if not ok:
        return 409, {"error": reason}
    remote = body.get("digest") if isinstance(body.get("digest"), dict) else {}
    remote_ids = remote.get("ids")
    if remote_ids is not None and (
            not isinstance(remote_ids, list)
            or len(remote_ids) > MAX_DIGEST_IDS
            or not all(isinstance(i, str) and mesh.SAFE_ID_RE.match(i)
                       for i in remote_ids)):
        return 400, {"error": "digest ids invalid or too many"}
    want_ids = body.get("want_ids") or []
    if (not isinstance(want_ids, list)
            or len(want_ids) > MAX_DIGEST_RESPONSE_ENVELOPES
            or not all(isinstance(i, str) and mesh.SAFE_ID_RE.match(i)
                       for i in want_ids)):
        return 400, {"error": "want_ids invalid or too many"}
    mine = local_digest(conn)
    missing_from_you = plan_missing(mine, remote)[:MAX_BATCH_ENVELOPES]
    give_ids = list(want_ids)
    if not give_ids and remote_ids is not None:
        give_ids = plan_missing(remote, mine)[:MAX_DIGEST_RESPONSE_ENVELOPES]
    return 200, {
        "genesis_hash": mine["genesis_hash"],
        "digest": mine,
        "missing_from_you": missing_from_you,
        "envelopes_for_you": fetch_envelopes(conn, give_ids),
    }


def handle_peers(conn: sqlite3.Connection) -> tuple[int, dict]:
    """GET /peers handler logic. Max 16 active records."""
    if not gossip_enabled():
        return 503, {"error": "gossip disabled (kill-switch)"}
    load_seed_peers(conn)
    peers = list_peers(conn, MAX_PEERS_RESPONSE)
    return 200, {"peers": peers, "count": len(peers),
                 "max_peers": MAX_PEERS_RESPONSE}
