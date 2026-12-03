"""Witness process-restart persistence: identities and Paxos state survive
a full shutdown of every witness and a fresh process reopening the disks.
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from witness.cluster import build_cluster, reopen_cluster
from witness.network import Network
from witness.publisher import Publisher
from witness.printer import Printer

failures = 0


def expect(name, cond, detail=""):
    global failures
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")
    failures += not cond


base = tempfile.mkdtemp(prefix="witness-restart-")
try:
    cdir = os.path.join(base, "cluster")
    net1, witnesses, anchors = build_cluster(cdir, seed=3)
    pub = Publisher("issuer", net1, ["w1", "w2", "w3"],
                    os.path.join(cdir, "desk"))
    pub.bootstrap()
    book = pub.next_book_id()
    value = b"cover-restart"
    res = pub.issue(book, value, anchors)
    expect("发号成功并形成凭据", res.credential is not None)

    # Simulate a full data-center power event: drop every in-memory object,
    # keeping only the on-disk directories.
    old_pks = dict(anchors)
    del net1, witnesses, pub, res

    # Fresh process: new network simulator, reopen disks from scratch.
    net2 = Network(seed=99)
    reopened, anchors2 = reopen_cluster(cdir, net2)
    expect("三个见证均从独立磁盘重新打开", set(reopened) == {"w1", "w2", "w3"})
    expect("公钥身份跨重启保持不变",
            all(anchors2[k] == old_pks[k] for k in old_pks))

    # A replacement issuer with an empty desk must recover history and be
    # able to reconstruct the credential purely from REPLAY on reopened disks.
    pub2 = Publisher("issuer-2", net2, ["w1", "w2", "w3"],
                     os.path.join(cdir, "desk-2"))
    boot = pub2.bootstrap()
    expect("历史书号在重启后仍被识别", boot["known_books"] == [book])
    expect("ballot 高水位延续",
           pub2.state["ballot_counter"] > 1)

    cred = pub2.collect_replay_credential(book)
    expect("重启后可重建法定人数凭据", cred is not None)
    printer = Printer("printer", anchors2)
    ok, why = printer.accept(cred)
    expect("重建凭据用原公钥离线验证通过", ok, why)
    expect("重建出的摘要与重启前一致",
           bytes.fromhex(cred["value_hex"]) == value)

    # New books keep being issued correctly after restart.
    new_book = pub2.next_book_id()
    r2 = pub2.issue(new_book, b"after-restart", anchors2)
    expect("重启后新新书号发号成功", r2.credential is not None
           and Printer("p2", anchors2).can_validate(r2.credential))
    expect("书号序列接续而非重用", new_book == str(int(book) + 1))
finally:
    shutil.rmtree(base, ignore_errors=True)

print("ALL PASS" if failures == 0 else f"{failures} FAILURE(S)")
raise SystemExit(1 if failures else 0)
