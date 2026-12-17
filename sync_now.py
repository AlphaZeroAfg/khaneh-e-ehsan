#!/usr/bin/env python3
"""sync_now.py — node-initiated gossip sync round with a seed/peer node.

Many nodes have no public inbound URL (NAT, phone, laptop), so the
peer cannot call them. Instead this node initiates both directions
in one round:

1. Build the local digest and POST it to <seed>/gossip/digest.
2. Absorb the envelopes the peer offers (pull) through the real
   gossip absorb pipeline (original-sender signatures verified).
3. Push the local envelopes the peer says it lacks (missing_from_you)
   via POST <seed>/gossip/sync. Skipped when there is nothing to push,
   so idle re-runs cost no rate-limit tokens and create no duplicates.

Seed URL: config.json "seed_url", --seed, or MESH_SEED_URL.
Node name: config.json "gossip_node_name", --name, or MESH_NODE_NAME.

A 503 from the peer means its gossip lock is still closed
(gossip_enabled not set there yet). A 409 means the genesis hashes
differ: different networks, never merged silently (see README).
Sync is manual per round; there is no background daemon yet.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gossip  # noqa: E402
import mesh  # noqa: E402
from join_node import node_name, seed_url  # noqa: E402


def post_json(seed: str, path: str, body: dict) -> tuple[int | None, dict]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        seed + path, data=data, method="POST",
        headers={"Content-Type": "application/json",
                 "ngrok-skip-browser-warning": "true"})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"error": raw[:200]}
    except Exception as exc:
        return None, {"error": str(exc)}


def summarize(label: str, results: list[dict]) -> Counter:
    counts = Counter(r.get("status", "unknown") for r in results)
    print(f"{label}: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
                          if counts else "no messages"))
    for r in results:
        if r.get("status") not in ("accepted", "duplicate"):
            print(f"  - {r.get('id')}: {r.get('status')} ({r.get('reason', '')})")
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default=None, help="this node's member name")
    parser.add_argument("--seed", default=None, help="seed/peer node base URL")
    args = parser.parse_args()
    name = node_name(args.name)
    seed = seed_url(args.seed)

    if not gossip.gossip_enabled():
        print("Gossip is disabled on this node. config.json needs "
              "active=true and gossip_enabled=true (deliberate opt-in).")
        return 2

    mesh.ensure_layout()
    conn = mesh.connect()
    mesh.register_default_nodes(conn)
    digest = gossip.local_digest(conn)
    if not digest.get("genesis_hash"):
        print("No genesis recorded on this node yet. Run the first-run "
              "steps in README (python3 mesh.py init, then genesis-pin "
              "<public-hash> to join an existing network, or "
              "genesis-init for a new house).")
        return 2

    print(f"Syncing with peer: {seed}")
    print(f"Local ledger: {digest['count']} envelopes in gossip store")
    status, reply = post_json(seed, "/gossip/digest", {
        "genesis_hash": digest["genesis_hash"],
        "digest": digest,
        "want_ids": [],
    })
    if status == 503:
        print("The peer's gossip lock is still closed (503). Its operator "
              "must set gossip_enabled=true in config.json and restart "
              "the node; then run sync_now.py again.")
        return 2
    if status == 409:
        print(f"Genesis hashes differ (409): {reply.get('error')}")
        print("Sync refused: these are different networks. Gossip sync "
              "requires the same genesis hash — pin the network's "
              "public hash with `mesh.py genesis-pin <hash>` "
              "(see README).")
        return 2
    if status != 200:
        print(f"Peer reply failed (HTTP {status}): {reply.get('error')}")
        return 1

    remote = reply.get("digest", {})
    print(f"Peer ledger: {remote.get('count', '?')} envelopes in gossip store")

    # Pull: absorb what the peer offered, HELLOs first.
    offered = reply.get("envelopes_for_you") or []
    offered.sort(key=lambda e: (0 if e.get("type") == "HELLO" else 1,
                                str(e.get("from", "")),
                                e.get("seq") if isinstance(e.get("seq"), int) else 0))
    pulled = [gossip.absorb_envelope(conn, env, relay_peer="seed")
              for env in offered]
    summarize("Pull from peer", pulled)

    # Push: send what the peer lacks.
    missing_ids = reply.get("missing_from_you") or []
    envelopes = gossip.fetch_envelopes(conn, missing_ids)
    if not envelopes:
        print("Push to peer: nothing to send.")
    else:
        status, reply2 = post_json(seed, "/gossip/sync", {
            "genesis_hash": digest["genesis_hash"],
            "from_peer": name,
            "envelopes": envelopes,
        })
        if status == 503:
            print("The peer's gossip lock closed (503); push not sent.")
            return 2
        if status != 200:
            print(f"Push failed (HTTP {status}): {reply2.get('error')}")
            return 1
        summarize("Push to peer", reply2.get("results") or [])

    after = gossip.local_digest(conn)
    print(f"Local ledger after sync: {after['count']} envelopes")
    if len(offered) >= gossip.MAX_DIGEST_RESPONSE_ENVELOPES or \
            len(missing_ids) >= gossip.MAX_BATCH_ENVELOPES:
        print("Note: one round's cap was reached; run sync_now.py again "
              "to continue.")
    print("Sync complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
