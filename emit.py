#!/usr/bin/env python3
"""emit.py — create a fresh signed EMIT on this node.

The envelope is absorbed into the local ledger/gossip store and
reaches peers on the next sync_now.py push (or POST it directly to a
seed's /emit with your own client). Run join_node.py first so this
node has an identity and a registered HELLO.

Node name: config.json "gossip_node_name", --name, or MESH_NODE_NAME.
"""

import argparse
import json
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gossip  # noqa: E402
import mesh  # noqa: E402
from join_node import node_name  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default=None, help="this node's member name")
    parser.add_argument("--topic", default="hello-from-my-node")
    parser.add_argument("--text", default="Hello from my node; this message "
                        "was created locally and travels by gossip sync.")
    args = parser.parse_args()
    name = node_name(args.name)

    mesh.ensure_layout()
    conn = mesh.connect()
    mesh.register_default_nodes(conn)
    if name not in mesh.load_nodes(conn):
        print("Run join_node.py first so this node has an identity.")
        return 1
    gossip.ensure_gossip_tables(conn)
    row = conn.execute(
        "SELECT COALESCE(MAX(seq), 1) FROM gossip_envelopes WHERE sender=?",
        (name,)).fetchone()
    seq = int(row[0]) + 1
    msg = {
        "type": "EMIT",
        "from": name,
        "id": f"{name.lower()}-emit-{seq:03d}",
        "seq": seq,
        "ref": f"{name.lower()}-hello-001",
        "ts": date.today().isoformat(),
        "payload": {"topic": args.topic, "text": args.text},
    }
    signed = mesh.sign_ed25519(msg, name)
    result = gossip.absorb_envelope(conn, signed, relay_peer=None)
    print(json.dumps(result, ensure_ascii=False))
    if result["status"] == "accepted":
        print(f"Signed EMIT stored locally: {msg['id']} (seq={seq})")
        print("Run sync_now.py to push it to your peer.")
        return 0
    print("EMIT was not accepted; the output above says why.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
