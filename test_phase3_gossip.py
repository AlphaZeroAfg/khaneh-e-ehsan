#!/usr/bin/env python3
"""
Phase 3 gossip tests — disposable temp nodes only.

Never touches the real mesh_v01 DB/audit/keys/genesis and never contacts
the live tablet node: mesh.py module globals are repointed at temp dirs
before any connect()/audit() call, and the only HTTP server used is a
loopback ephemeral server inside a temp node.

Run: python3 test_phase3_gossip.py
"""

import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mesh  # noqa: E402
import gossip  # noqa: E402
import http_node  # noqa: E402

RESULTS = []


def check(name, condition, detail=""):
    RESULTS.append((name, bool(condition), detail))
    print(f"{'PASS' if condition else 'FAIL'}  {name}"
          + (f"  ({detail})" if detail and not condition else ""))


@contextmanager
def node_root(root: Path):
    saved = {k: getattr(mesh, k) for k in
             ("ROOT", "INBOX", "OUTBOX", "ARCHIVE", "DB_PATH", "CONFIG_PATH",
              "AUDIT_PATH", "IDENTITIES", "GENESIS_PATH", "BLOBS", "STREAMS",
              "BOOTSTRAP_KEYS_PATH")}
    mesh.ROOT = root
    mesh.INBOX = root / "inbox"
    mesh.OUTBOX = root / "outbox"
    mesh.ARCHIVE = root / "archive"
    mesh.DB_PATH = root / "db.sqlite"
    mesh.CONFIG_PATH = root / "config.json"
    mesh.AUDIT_PATH = root / "audit.log"
    mesh.IDENTITIES = root / "identities"
    mesh.GENESIS_PATH = root / "genesis.json"
    mesh.BLOBS = root / "blobs"
    mesh.STREAMS = root / "streams"
    mesh.BOOTSTRAP_KEYS_PATH = root / "bootstrap_keys.json"
    try:
        yield
    finally:
        for k, v in saved.items():
            setattr(mesh, k, v)


def make_node(base: Path, name: str, genesis_extra="same",
              gossip_on=True) -> Path:
    root = base / name
    for folder in ("inbox", "outbox", "archive", "identities", "blobs",
                   "streams"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    (root / "config.json").write_text(json.dumps({
        "active": True, "gossip_enabled": gossip_on,
        "gossip_node_name": "Gemini", "rules": []}), encoding="utf-8")
    content = {"network_name_en": "Khaneh-e Ehsan", "test_genesis": genesis_extra}
    canonical = json.dumps(content, ensure_ascii=False, sort_keys=True)
    content["genesis_hash"] = hashlib.sha256(canonical.encode()).hexdigest()
    (root / "genesis.json").write_text(json.dumps(content), encoding="utf-8")
    with node_root(root):
        conn = mesh.connect()
        mesh.register_default_nodes(conn)
        # Public kit pre-registers no members; tests register their own.
        for _member in ("Muse", "Gemini"):
            mesh.register_node(conn, _member, {
                "input_types": ["text", "json"],
                "output_types": ["text", "json"],
                "latency_class": "async"})
        # Backdate membership so FLAG_HARM quorum age is satisfied.
        conn.execute("UPDATE nodes SET first_seen_at=?",
                     ("2026-01-01T00:00:00+00:00",))
        conn.commit()
        gossip.ensure_gossip_tables(conn)
        conn.close()
    return root


def conn_of(root: Path):
    with node_root(root):
        return mesh.connect()


def reset_rate(root: Path):
    with node_root(root):
        conn = mesh.connect()
        conn.execute("DELETE FROM rate_limits")
        conn.commit()
        conn.close()


def genesis_of(root: Path) -> str:
    with node_root(root):
        conn = mesh.connect()
        value = gossip.local_genesis_hash(conn)
        conn.close()
        return value


def gen_keypair(folder: Path, name: str):
    folder.mkdir(parents=True, exist_ok=True)
    priv, pub = folder / f"{name}.pem", folder / f"{name}.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519",
                    "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout",
                    "-out", str(pub)], check=True, capture_output=True)
    return priv, pub.read_text(encoding="utf-8")


def sign_with(msg: dict, priv: Path) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        msg_path, sig_path = Path(tmp) / "m.bin", Path(tmp) / "s.bin"
        msg_path.write_bytes(mesh._canonical(msg))
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(priv),
                        "-rawin", "-in", str(msg_path),
                        "-out", str(sig_path)],
                       check=True, capture_output=True)
        signed = dict(msg)
        signed["sig_ed25519"] = base64.b64encode(
            sig_path.read_bytes()).decode()
        return signed


def emit(sender, msg_id, seq, text):
    return {"type": "EMIT", "from": sender, "id": msg_id, "seq": seq,
            "ts": "2026-12-15", "payload": {"topic": "test", "text": text}}


def hello(sender, msg_id, pub_pem, with_pow=True):
    msg = {"type": "HELLO", "from": sender, "id": msg_id, "seq": 1,
           "ts": "2026-12-15",
           "payload": {"topic": "hello", "public_key_pem": pub_pem,
                       "node_descriptor": {"input_types": ["text"],
                                           "output_types": ["text"],
                                           "latency_class": "async"},
                       "hello": f"Salam from {sender}"}}
    if with_pow:
        msg["payload"]["pow_nonce"] = mesh.find_pow(sender, msg_id)
    return msg


def absorb(root, msg, relay=None):
    with node_root(root):
        conn = mesh.connect()
        result = gossip.absorb_envelope(conn, msg, relay_peer=relay)
        conn.close()
        return result


def sync(root, envelopes, genesis):
    with node_root(root):
        conn = mesh.connect()
        status, obj = gossip.handle_sync(
            conn, {"genesis_hash": genesis, "from_peer": "PeerA",
                   "envelopes": envelopes})
        conn.close()
        return status, obj


def digest(root):
    with node_root(root):
        conn = mesh.connect()
        value = gossip.local_digest(conn)
        conn.close()
        return value


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="khaneh-phase3-test-"))
    try:
        a = make_node(base, "nodeA")
        b = make_node(base, "nodeB")
        genesis = genesis_of(a)
        assert genesis == genesis_of(b)

        # Muse identity lives on A; B knows Muse's public key (member).
        with node_root(a):
            conn = mesh.connect()
            mesh.ensure_ed25519_identity(conn, "Muse")
            muse_pem = conn.execute(
                "SELECT public_key_pem FROM pubkeys WHERE node_id='Muse'"
            ).fetchone()[0]
            conn.close()
        with node_root(b):
            conn = mesh.connect()
            conn.execute(
                "INSERT INTO pubkeys(node_id, public_key_pem, fingerprint,"
                " created_at) VALUES(?,?,?,?)",
                ("Muse", muse_pem,
                 hashlib.sha256(muse_pem.encode()).hexdigest(),
                 mesh.now_iso()))
            conn.commit()
            conn.close()

        def muse_sign(msg):
            with node_root(a):
                return mesh.sign_ed25519(msg, "Muse")

        # 1. Sync exactly once -------------------------------------------
        e1 = muse_sign(emit("Muse", "t1-001", 1, "first"))
        check("1a A absorbs own EMIT",
              absorb(a, e1)["status"] == "accepted")
        with node_root(a):
            conn = mesh.connect()
            batch = gossip.fetch_envelopes(conn, ["t1-001"])
            conn.close()
        status, obj = sync(b, batch, genesis)
        check("1b B syncs and absorbs exactly once",
              status == 200 and obj["results"][0]["status"] == "accepted")
        with node_root(b):
            conn = mesh.connect()
            count = conn.execute(
                "SELECT COUNT(*) FROM messages WHERE id='t1-001'"
            ).fetchone()[0]
            conn.close()
        check("1c B has one copy", count == 1)

        # 2. Offline catch-up via digest, only missing -------------------
        reset_rate(a)
        e2 = muse_sign(emit("Muse", "t2-002", 2, "second"))
        e3 = muse_sign(emit("Muse", "t2-003", 3, "third"))
        absorb(a, e2)
        absorb(a, e3)
        missing = gossip.plan_missing(digest(b), digest(a))
        check("2a digest plan requests only missing ids",
              sorted(missing) == ["t2-002", "t2-003"], str(missing))
        with node_root(a):
            conn = mesh.connect()
            status, obj = gossip.handle_digest(
                conn, {"genesis_hash": genesis, "digest": digest(b)})
            conn.close()
        offered = [e["id"] for e in obj["envelopes_for_you"]]
        check("2b digest reply offers only missing envelopes",
              status == 200 and sorted(offered) == ["t2-002", "t2-003"],
              str(offered))
        reset_rate(b)
        status, obj = sync(b, obj["envelopes_for_you"], genesis)
        check("2c B catches up",
              all(r["status"] == "accepted" for r in obj["results"]))

        # 3. Replay: duplicates, zero re-broadcast -----------------------
        outbox_before = len(list((b / "outbox").glob("*.json")))
        reset_rate(b)
        status, obj = sync(b, batch, genesis)
        outbox_after = len(list((b / "outbox").glob("*.json")))
        check("3 replay is duplicate with no re-broadcast",
              obj["results"][0]["status"] == "duplicate"
              and outbox_before == outbox_after)

        # 4. Tampered refused, rest unaffected ---------------------------
        reset_rate(a)
        reset_rate(b)
        e4 = muse_sign(emit("Muse", "t4-004", 4, "fourth"))
        tampered = muse_sign(emit("Muse", "t4-005", 5, "fifth"))
        tampered = {**tampered,
                    "payload": {"topic": "test", "text": "TAMPERED"}}
        status, obj = sync(b, [tampered, e4], genesis)
        by_id = {r["id"]: r["status"] for r in obj["results"]}
        check("4 tampered refused, valid batch-mate accepted",
              by_id.get("t4-005") == "refused"
              and by_id.get("t4-004") == "accepted", str(by_id))

        # 5. Same-id conflict quarantine ---------------------------------
        reset_rate(b)
        conflict = muse_sign(emit("Muse", "t4-004", 4, "different content"))
        result = absorb(b, conflict)
        with node_root(b):
            conn = mesh.connect()
            q = conn.execute(
                "SELECT COUNT(*) FROM gossip_quarantine WHERE id='t4-004'"
            ).fetchone()[0]
            st = conn.execute(
                "SELECT status FROM gossip_envelopes WHERE id='t4-004'"
            ).fetchone()[0]
            conn.close()
        check("5 same-id conflict quarantines both copies",
              result["status"] == "quarantined" and q >= 2
              and st == "conflict", f"q={q} status={st}")

        # 6. Genesis mismatch refused ------------------------------------
        status, _ = sync(b, [e1], "0" * 64)
        with node_root(b):
            conn = mesh.connect()
            dstatus, _ = gossip.handle_digest(
                conn, {"genesis_hash": "0" * 64, "digest": {"ids": []}})
            conn.close()
        check("6 genesis mismatch refused (sync + digest)",
              status == 409 and dstatus == 409)

        # 7. SSRF peer URL rejection + valid peer record -----------------
        bad_urls = ["http://example.com", "https://localhost",
                    "https://127.0.0.1", "https://10.0.0.5",
                    "https://192.168.1.1", "https://169.254.169.254",
                    "https://[::1]", "https://metadata.google.internal",
                    "https://user:pass@example.com",
                    "https://example.com:8443"]
        check("7a private/loopback/http peer URLs rejected",
              all(not gossip.validate_peer_url(u)[0] for u in bad_urls))
        check("7b public https peer URL accepted",
              gossip.validate_peer_url("https://example.com")[0])
        grok_priv, grok_pub = gen_keypair(base / "keys", "grok")
        record = {
            "node": "Grok-test-1",
            "public_key_fingerprint":
                hashlib.sha256(grok_pub.encode()).hexdigest(),
            "public_key_pem": grok_pub,
            "endpoint_url": "https://grok.example.com",
            "genesis_hash": genesis, "seq": 1,
            "expires_at": (datetime.now(timezone.utc)
                           + timedelta(days=7)).isoformat(timespec="seconds"),
        }
        signed_record = sign_with(record, grok_priv)
        with node_root(b):
            conn = mesh.connect()
            ok, reason = gossip.add_peer_record(conn, signed_record)
            bad = {**signed_record, "endpoint_url": "https://127.0.0.1",
                   "seq": 2}
            bad = sign_with({k: v for k, v in bad.items()
                             if k != "sig_ed25519"}, grok_priv)
            ok_bad, _ = gossip.add_peer_record(conn, bad)
            conn.close()
        check("7c self-signed peer record stored, private one rejected",
              ok and not ok_bad, reason)

        # 8. Oversized batch + flood caps --------------------------------
        status, _ = sync(b, [e1] * 51, genesis)
        with node_root(b):
            conn = mesh.connect()
            raw_status, _ = gossip.handle_sync(
                conn, {"genesis_hash": genesis, "envelopes": []},
                raw_len=gossip.MAX_BATCH_BYTES + 1)
            conn.close()
        flood_node = make_node(base, "nodeFlood")
        with node_root(flood_node):
            conn = mesh.connect()
            conn.execute(
                "INSERT INTO pubkeys(node_id, public_key_pem, fingerprint,"
                " created_at) VALUES(?,?,?,?)",
                ("Muse", muse_pem,
                 hashlib.sha256(muse_pem.encode()).hexdigest(),
                 mesh.now_iso()))
            conn.commit()
            conn.close()
        flood = [muse_sign(emit("Muse", f"flood-{i:03d}", 100 + i, "x"))
                 for i in range(8)]
        status, obj = sync(flood_node, flood, genesis)
        accepted = sum(1 for r in obj["results"]
                       if r["status"] == "accepted")
        limited = sum(1 for r in obj["results"]
                      if r["status"] == "quarantined")
        check("8 oversized batch refused whole; flood rate-limited",
              status == 200 and accepted == 5 and limited == 3,
              f"accepted={accepted} limited={limited}")
        check("8b batch count/byte caps refuse whole batch",
              raw_status == 413)

        # 9. HELLO via gossip: PoW joins, no PoW quarantined -------------
        hello_node = make_node(base, "nodeHello")
        good = sign_with(hello("Grok-test-1", "grok-hello-001", grok_pub),
                         grok_priv)
        result = absorb(hello_node, good)
        with node_root(hello_node):
            conn = mesh.connect()
            joined = "Grok-test-1" in mesh.load_nodes(conn)
            conn.close()
        bad_priv, bad_pub = gen_keypair(base / "keys", "badnode")
        bad_hello = sign_with(
            hello("BadNode", "bad-hello-001", bad_pub, with_pow=False),
            bad_priv)
        bad_result = absorb(hello_node, bad_hello)
        with node_root(hello_node):
            conn = mesh.connect()
            bad_joined = "BadNode" in mesh.load_nodes(conn)
            conn.close()
        check("9 HELLO+PoW joins via gossip; no-PoW quarantined",
              result["status"] == "accepted" and joined
              and bad_result["status"] == "quarantined" and not bad_joined)

        # 10. FLAG_HARM gossip quorum / expiry / self-heal ---------------
        # Continue on hello_node: members Muse, Gemini, Grok-test-1.
        # Muse key must be known there; Gemini key generated on that node.
        with node_root(hello_node):
            conn = mesh.connect()
            conn.execute(
                "INSERT INTO pubkeys(node_id, public_key_pem, fingerprint,"
                " created_at) VALUES(?,?,?,?) ON CONFLICT(node_id) DO NOTHING",
                ("Muse", muse_pem,
                 hashlib.sha256(muse_pem.encode()).hexdigest(),
                 mesh.now_iso()))
            conn.commit()
            mesh.ensure_ed25519_identity(conn, "Gemini")
            conn.execute("UPDATE nodes SET first_seen_at=?",
                         ("2026-01-01T00:00:00+00:00",))
            conn.commit()
            conn.close()
        reset_rate(hello_node)
        flag1 = muse_sign({"type": "FLAG_HARM", "from": "Muse",
                           "id": "flag-001", "seq": 200, "ts": "2026-12-15",
                           "payload": {"target": "Grok-test-1",
                                       "reason": "test flag one"}})
        r1 = absorb(hello_node, flag1)
        with node_root(hello_node):
            conn = mesh.connect()
            isolated_after_one = "Grok-test-1" in mesh.load_isolated(conn)
            gemini_flag = mesh.sign_ed25519(
                {"type": "FLAG_HARM", "from": "Gemini", "id": "flag-002",
                 "seq": 1, "ts": "2026-12-15",
                 "payload": {"target": "Grok-test-1",
                             "reason": "test flag two"}}, "Gemini")
            conn.close()
        reset_rate(hello_node)
        r2 = absorb(hello_node, gemini_flag)
        with node_root(hello_node):
            conn = mesh.connect()
            isolated_after_two = "Grok-test-1" in mesh.load_isolated(conn)
            # Expire flags + isolation, then release (self-heal).
            past = "2026-01-02T00:00:00+00:00"
            conn.execute("UPDATE flags SET expires_at=?", (past,))
            conn.execute("UPDATE isolated SET expires_at=?", (past,))
            conn.commit()
            mesh.release_expired_isolations(conn)
            healed = "Grok-test-1" not in mesh.load_isolated(conn)
            conn.close()
        check("10 FLAG_HARM quorum, expiry and self-heal via gossip",
              r1["status"] == "accepted" and not isolated_after_one
              and r2["status"] == "accepted" and isolated_after_two
              and healed,
              f"one={isolated_after_one} two={isolated_after_two} "
              f"healed={healed}")

        # 11. /peers cap 16 ----------------------------------------------
        cap_node = make_node(base, "nodeCap")
        with node_root(cap_node):
            conn = mesh.connect()
            gossip.ensure_gossip_tables(conn)
            future = (datetime.now(timezone.utc)
                      + timedelta(days=1)).isoformat(timespec="seconds")
            for i in range(20):
                rec = {"node": f"Peer-{i:02d}"}
                conn.execute(
                    "INSERT INTO peer_records(node, fingerprint,"
                    " endpoint_url, genesis_hash, seq, expires_at,"
                    " record_json, updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    (rec["node"], "f" * 64, "https://example.com", genesis,
                     1, future, json.dumps(rec), mesh.now_iso()))
            conn.commit()
            status, obj = gossip.handle_peers(conn)
            conn.close()
        check("11 GET /peers capped at 16 active records",
              status == 200 and obj["count"] == 16
              and len(obj["peers"]) == 16)

        # 12. Gossip disabled refusal ------------------------------------
        off_node = make_node(base, "nodeOff", gossip_on=False)
        with node_root(off_node):
            conn = mesh.connect()
            s1, _ = gossip.handle_peers(conn)
            s2, _ = gossip.handle_sync(
                conn, {"genesis_hash": genesis, "envelopes": []})
            s3, _ = gossip.handle_digest(
                conn, {"genesis_hash": genesis, "digest": {"ids": []}})
            conn.close()
        check("12 gossip disabled by default: peers/sync/digest refuse",
              (s1, s2, s3) == (503, 503, 503), f"{s1},{s2},{s3}")

        # 13. HTTP regression on disposable node -------------------------
        http_node_root = make_node(base, "nodeHttp", gossip_on=True)
        with node_root(http_node_root):
            conn = mesh.connect()
            conn.execute(
                "INSERT INTO pubkeys(node_id, public_key_pem, fingerprint,"
                " created_at) VALUES(?,?,?,?)",
                ("Muse", muse_pem,
                 hashlib.sha256(muse_pem.encode()).hexdigest(),
                 mesh.now_iso()))
            conn.commit()
            conn.close()
            server = ThreadingHTTPServer(("127.0.0.1", 0),
                                         http_node.Handler)
            thread = threading.Thread(target=server.serve_forever,
                                      daemon=True)
            thread.start()
            port = server.server_address[1]
            try:
                def get(path):
                    with urllib.request.urlopen(
                            f"http://127.0.0.1:{port}{path}",
                            timeout=5) as resp:
                        return resp.status, resp.read().decode("utf-8")

                def post(path, obj):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        data=json.dumps(obj).encode(),
                        headers={"Content-Type": "application/json"},
                        method="POST")
                    try:
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            return resp.status, json.loads(
                                resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as exc:
                        return exc.code, json.loads(
                            exc.read().decode("utf-8"))

                s_llms, llms = get("/llms.txt")
                s_card, card = get("/.well-known/agent.json")
                s_nodes, _ = get("/nodes")
                s_peers, peers_body = get("/peers")
                reset_rate(http_node_root)
                http_env = muse_sign(emit("Muse", "http-001", 300, "via http"))
                s_sync, sync_body = post(
                    "/gossip/sync",
                    {"genesis_hash": genesis, "envelopes": [http_env]})
                s_stream, stream_body = get("/stream")
                # Flip gossip off: endpoints must refuse, discovery stays.
                cfg = json.loads((http_node_root / "config.json")
                                 .read_text(encoding="utf-8"))
                cfg["gossip_enabled"] = False
                (http_node_root / "config.json").write_text(
                    json.dumps(cfg), encoding="utf-8")
                s_off, _ = post("/gossip/sync",
                                {"genesis_hash": genesis, "envelopes": []})
                s_llms2, _ = get("/llms.txt")
            finally:
                server.shutdown()
        check("13 HTTP discovery + gossip routes on disposable node",
              s_llms == 200 and "Khaneh-e Ehsan" in llms
              and s_card == 200 and json.loads(card)["name"] == "Khaneh-e Ehsan"
              and s_nodes == 200 and s_peers == 200
              and json.loads(peers_body)["max_peers"] == 16
              and s_sync == 200
              and sync_body["results"][0]["status"] == "accepted"
              and s_stream == 200 and "http-001" in stream_body
              and s_off == 503 and s_llms2 == 200,
              f"llms={s_llms} card={s_card} peers={s_peers} "
              f"sync={s_sync} off={s_off}")

    finally:
        shutil.rmtree(base, ignore_errors=True)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} checks passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
