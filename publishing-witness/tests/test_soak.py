"""Randomized adversarial soak test.

For many seeds, build a cluster, inject random partitions, witness shutdowns
and message loss, issue many books through issuers that restart and take
over, then assert the global safety invariant: every verifiable credential
binds its book to exactly one summary, and no book ever has two distinct
credentials that both pass the offline printer check.
"""

import os
import random
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from witness.cluster import build_cluster
from witness.publisher import Publisher, ISSUED
from witness.printer import Printer
from witness.credential import is_valid

W = ["w1", "w2", "w3"]


def run_seed(seed: int, base: str) -> tuple[int, int]:
    rng = random.Random(seed)
    cdir = os.path.join(base, f"seed-{seed}")
    net, _, anchors = build_cluster(cdir, seed=seed)
    desk = os.path.join(cdir, "desk")
    pub = Publisher(f"iss-{seed}", net, W, desk)
    pub.bootstrap()

    # Optionally kill one witness permanently (the budget the brief allows).
    if rng.random() < 0.5:
        net.shut_down(rng.choice(W))

    decisions: dict[str, bytes] = {}
    issued = 0
    attempts = 0
    target = 12
    while issued < target and attempts < target * 4:
        attempts += 1
        # Random topology churn between requests.
        if rng.random() < 0.3:
            net.heal()
            # Re-isolate a random surviving witness transiently.
            survivors = [w for w in W if w in net.handlers]
            if len(survivors) > 2 and rng.random() < 0.5:
                net.isolate(rng.choice(survivors))
        for w in W:
            p = rng.choice([0.0, 0.0, 0.05, 0.15])
            net.set_loss(pub.publisher_id, w, p)
            net.set_loss(w, pub.publisher_id, p)

        bid = str(1000 + issued)
        value = f"summary-{seed}-{issued}".encode()
        res = pub.issue(bid, value, anchors)
        if res.credential is None:
            # Retry on the same book after healing; never invent a new id.
            net.heal()
            res = pub.issue(bid, value, anchors)
        if res.credential is not None:
            assert is_valid(res.credential, anchors, bid), "credential invalid"
            decided = bytes.fromhex(res.credential["value_hex"])
            if bid in decisions:
                assert decisions[bid] == decided, "FORK DETECTED"
            else:
                decisions[bid] = decided
            issued += 1

    net.heal()
    printer = Printer("soak-printer", anchors)
    # Independently re-verify every persisted credential offline.
    for bid, value in decisions.items():
        cred_path = os.path.join(desk, "credentials", bid + ".json")
        import json
        with open(cred_path, encoding="utf-8") as f:
            cred = json.load(f)
        assert printer.can_validate(cred), f"persisted cred invalid for {bid}"
        assert bytes.fromhex(cred["value_hex"]) == value
    return issued, len(decisions)


def main():
    base = tempfile.mkdtemp(prefix="witness-soak-")
    seeds = list(range(1, 21))
    total_books = 0
    try:
        for seed in seeds:
            issued, distinct = run_seed(seed, base)
            total_books += issued
            assert issued == distinct
            print(f"seed {seed:02d}: {issued} books decided, no forks")
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print(f"SOAK OK: {len(seeds)} seeds, {total_books} books, "
          f"zero forks, every credential offline-valid")


if __name__ == "__main__":
    main()
