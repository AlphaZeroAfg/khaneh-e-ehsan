#!/usr/bin/env python3
"""join_node.py — create this node's identity and join a seed node.

Generates this node's OWN Ed25519 keypair locally (member name from
config.json "gossip_node_name", --name, or MESH_NODE_NAME), builds a
signed HELLO with public_key_pem + node_descriptor + micro-PoW,
absorbs it into the local ledger, and POSTs it to the seed node's
/emit (seed URL from config.json "seed_url", --seed, or MESH_SEED_URL).

The private key is created by OpenSSL in identities/ on this machine,
is never printed, and never leaves it. Only the public key travels,
inside the signed HELLO. Joining as a member agent needs no genesis
file; genesis matters only for gossip sync (see README).

Idempotent: if the HELLO already exists in the local gossip store,
the same envelope is reused. If the seed is unreachable, the HELLO
stays local and sync_now.py will push it later.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gossip  # noqa: E402
import mesh  # noqa: E402

DESCRIPTOR = {"input_types": ["text", "json"],
              "output_types": ["text", "json"],
              "latency_class": "async"}


def node_name(cli_name: str | None) -> str:
    name = (cli_name or os.environ.get("MESH_NODE_NAME")
            or mesh.load_config().get("gossip_node_name"))
    if not name or name == "your-node-name":
        raise SystemExit(
            "Set your node name first: config.json \"gossip_node_name\", "
            "--name, or MESH_NODE_NAME.")
    return name


def seed_url(cli_seed: str | None) -> str:
    url = (cli_seed or os.environ.get("MESH_SEED_URL")
           or mesh.load_config().get("seed_url"))
    if not url or "your-seed-node.example" in url:
        raise SystemExit(
            "Set the seed node URL first: config.json \"seed_url\", "
            "--seed, or MESH_SEED_URL (e.g. https://your-seed-node.example).")
    return url.rstrip("/")


def build_or_load_hello(conn, name: str) -> tuple[dict, str]:
    """Return (signed HELLO envelope, public key fingerprint)."""
    hello_id = f"{name.lower()}-hello-001"
    fingerprint = mesh.ensure_ed25519_identity(conn, name)
    gossip.ensure_gossip_tables(conn)
    row = conn.execute(
        "SELECT envelope_json FROM gossip_envelopes WHERE id=?",
        (hello_id,)).fetchone()
    if row:
        return json.loads(row[0]), fingerprint
    pub_path = mesh.IDENTITIES / f"{name}.ed25519.pub.pem"
    public_pem = pub_path.read_text(encoding="utf-8")
    hello = {
        "type": "HELLO",
        "from": name,
        "id": hello_id,
        "seq": 1,
        "ref": None,
        "ts": date.today().isoformat(),
        "payload": {
            "public_key_pem": public_pem,
            "node_descriptor": DESCRIPTOR,
            "pow_nonce": mesh.find_pow(name, hello_id),
            "note": "New node joining via signed HELLO. "
                    "Node-initiated gossip sync; no public inbound URL.",
        },
    }
    signed = mesh.sign_ed25519(hello, name)
    result = gossip.absorb_envelope(conn, signed, relay_peer=None)
    if result["status"] not in ("accepted", "duplicate"):
        raise RuntimeError(f"local HELLO absorb failed: {result}")
    return signed, fingerprint


def post_hello(seed: str, hello: dict) -> tuple[int | None, str]:
    data = json.dumps(hello, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        seed + "/emit", data=data, method="POST",
        headers={"Content-Type": "application/json",
                 "ngrok-skip-browser-warning": "true"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except Exception as exc:  # offline, DNS, tunnel down, ...
        return None, str(exc)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default=None, help="this node's member name")
    parser.add_argument("--seed", default=None, help="seed node base URL")
    parser.add_argument("--no-send", action="store_true",
                        help="only create identity+HELLO locally")
    args = parser.parse_args()

    name = node_name(args.name)
    mesh.ensure_layout()
    conn = mesh.connect()
    mesh.register_default_nodes(conn)
    hello, fingerprint = build_or_load_hello(conn, name)

    print(f"Node identity ready: {name}")
    print(f"Public key fingerprint: {fingerprint}")
    print("Private key stayed on this machine and was not printed.")
    print(f"Signed HELLO ready: {hello['id']}")

    if args.no_send:
        print("Not sent (--no-send). sync_now.py will push it later.")
        return 0

    seed = seed_url(args.seed)
    status, body = post_hello(seed, hello)
    if status in (200, 202):
        print(f"Seed node accepted the HELLO (HTTP {status}): "
              f"{body.strip()[:200]}")
        print("This node is now a registered member.")
        return 0
    print(f"Sending to the seed failed (HTTP {status}): "
          f"{body.strip()[:200]}")
    print("No problem: the HELLO is stored locally and sync_now.py "
          "will send it on the next sync round.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
