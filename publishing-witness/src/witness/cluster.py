"""Cluster setup helpers: create three witnesses with independent disks."""

from __future__ import annotations

import os

from .network import Network
from .node import Witness


def build_cluster(base_dir: str, seed: int = 20261203):
    """Create three witnesses, each with its own directory and key pair.

    Returns (network, witnesses, trust_anchors).
    """
    net = Network(seed=seed)
    witnesses: dict[str, Witness] = {}
    trust_anchors: dict[str, bytes] = {}
    for i in range(3):
        wid = f"w{i + 1}"
        directory = os.path.join(base_dir, "disks", wid)
        os.makedirs(directory, exist_ok=True)
        w = Witness(wid, directory)
        witnesses[wid] = w
        trust_anchors[wid] = w.public_key
        net.register(wid, w)
    return net, witnesses, trust_anchors


def reopen_cluster(base_dir: str, net: Network):
    """Re-open surviving witnesses from their independent disks."""
    witnesses: dict[str, Witness] = {}
    trust_anchors: dict[str, bytes] = {}
    for i in range(3):
        wid = f"w{i + 1}"
        directory = os.path.join(base_dir, "disks", wid)
        if not os.path.exists(os.path.join(directory, "witness.json")):
            continue
        w = Witness.reopen(directory)
        witnesses[wid] = w
        trust_anchors[wid] = w.public_key
        net.register(wid, w)
    return witnesses, trust_anchors
