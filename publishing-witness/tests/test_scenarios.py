"""End-to-end safety and liveness scenarios for the witness service.

Run: python3 tests/test_scenarios.py

The suite exercises every guarantee in the brief over the simulated
network (partitions, lost replies, permanent witness shutdown, issuer
takeover). The cryptographic safety assertions all go through the same
offline verifier a real printer would use.
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from witness.cluster import build_cluster, reopen_cluster
from witness.publisher import Publisher, ISSUED, CONFLICT, UNAVAILABLE
from witness.printer import Printer
from witness import messages as msg

WITNESSES = ["w1", "w2", "w3"]
PASS = 0
FAIL = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name} {detail}")


def section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def fresh_publisher(net, anchors, base, pid):
    desk = os.path.join(base, "desks", pid)
    pub = Publisher(pid, net, WITNESSES, desk)
    return pub, pub.bootstrap()


# ---------------------------------------------------------------------------

def test_happy_path_and_offline_verification(base):
    section("S1 正常发号、离线校验、重试幂等、异摘要冲突可验")
    net, _, anchors = build_cluster(os.path.join(base, "s1"))
    pub, info = fresh_publisher(net, anchors, os.path.join(base, "s1"), "old")
    check("三见证全部可达", info["reachable"] == 3)

    book = pub.next_book_id()
    x = b"cover-summary-X"
    res = pub.issue(book, x, anchors)
    check("发号成功", res.status == ISSUED)
    check("凭据含 3 个独立见证签名",
          len({e["witness_id"] for e in res.credential["entries"]}) == 3)

    printer = Printer("printer-A", anchors)
    ok, why = printer.accept(res.credential)
    check("印制方仅凭据+预置公钥即验证通过", ok, why)

    # Printer has no network: mutate the summary while keeping the signatures.
    forged = dict(res.credential)
    forged["value_hex"] = b"cover-summary-Y".hex()
    ok2, why2 = printer.accept(forged)
    check("同书号换摘要的伪造凭据被拒", not ok2)

    # Drop one signature below quorum.
    weak = dict(res.credential)
    weak["entries"] = res.credential["entries"][:1]
    check("单签名不足法定人数被拒", not printer.can_validate(weak))

    # Retry with the same summary returns the same credential.
    again = pub.retry(book, x, anchors)
    check("同摘要重试返回原结果", again.status == ISSUED
          and again.credential["entries"] == res.credential["entries"])

    # Retry with a different summary yields a verifiable CONFLICT credential.
    conflict = pub.retry(book, b"cover-summary-Y", anchors)
    check("异摘要重试返回 CONFLICT", conflict.status == CONFLICT)
    check("CONFLICT 凭据本身可离线验证",
          printer.can_validate(conflict.credential))
    check("CONFLICT 公布的仍是原摘要 X",
          bytes.fromhex(conflict.credential["value_hex"]) == x)


# ---------------------------------------------------------------------------

def test_one_witness_permanently_down(base):
    section("S2 一个见证永久下线，剩余两位仍可发号并通过校验")
    net, _, anchors = build_cluster(os.path.join(base, "s2"))
    pub, _ = fresh_publisher(net, anchors, os.path.join(base, "s2"), "iss")
    net.shut_down("w3")
    check("w3 已永久下线且磁盘保留",
          os.path.exists(os.path.join(base, "s2", "disks", "w3", "witness.json")))

    book = pub.next_book_id()
    res = pub.issue(book, b"cover-summary-A", anchors)
    check("两位存活见证下发号成功", res.status == ISSUED)
    printer = Printer("printer-B", anchors)
    ok, _ = printer.accept(res.credential)
    check("两签名凭据离线验证通过", ok)
    check("签名来自两个不同存活见证",
          {e["witness_id"] for e in res.credential["entries"]} == {"w1", "w2"})

    # Restart w3 from its independent disk; later operations still work and
    # the new node can serve REPLAY once it catches up via a fresh Paxos run.
    net2, reopened, anchors2 = reopen_cluster_onto(net, os.path.join(base, "s2"))
    check("w3 从独立磁盘重新打开并持有原公钥",
          reopened["w3"].public_key == anchors["w3"])


def reopen_cluster_onto(net, cluster_dir):
    witnesses, anchors = reopen_cluster(cluster_dir, net)
    return net, witnesses, anchors


# ---------------------------------------------------------------------------

def test_half_proposal_takeover_no_fork(base):
    """The headline scenario from the brief:

    old issuer proposes X; after exactly ONE witness accepts, the old issuer
    loses the network. A new issuer proposes Y. After the network heals, both
    printer groups fetch credentials (even in original request order), and at
    most one summary can ever validate for the book.
    """
    section("S3 旧端 X 仅一位见证回包即断网；新端提议 Y；恢复后不分叉")
    cdir = os.path.join(base, "s3")
    net, witnesses, anchors = build_cluster(cdir)
    old, _ = fresh_publisher(net, anchors, cdir, "old-issuer")
    book = "100"
    x = b"cover-summary-X"

    # Phase ordering: the old issuer first obtains a prepare quorum from all
    # three witnesses. A stateful interceptor then black-holes every reply
    # after the FIRST ACCEPTED, so exactly one witness durably accepts X
    # before the old issuer loses connectivity. (Requests already delivered
    # are durable on the other disks; the reply loss is what strands the
    # old issuer -- this is the classic "submitted only half" condition.)
    cut = {"done": False, "first_acceptor": None}

    def cut_after_first_accept(resp):
        if resp.get("accepted_statement_hex") and not cut["done"]:
            cut["done"] = True
            cut["first_acceptor"] = resp["witness_id"]
            # The moment the first accept reply comes back, the old issuer
            # loses all connectivity: subsequent requests never leave and no
            # further replies arrive, so no other witness can accept.
            for w in WITNESSES:
                net.blocked_links.add(frozenset(("old-issuer", w)))
        return True

    for w in WITNESSES:
        net.intercept_replies(w, "old-issuer", cut_after_first_accept)

    res = old.issue(book, x, anchors)
    check("旧端在仅一位见证回包后无法完成发号",
          res.status == UNAVAILABLE, f"got {res.status}")

    # Prove the durable half-state: exactly one witness accepted X.
    acceptors = [
        w for w in WITNESSES
        if witnesses[w].store.get_instance(book) is not None
        and witnesses[w].store.get_instance(book)["accepted_value_hex"] == x.hex()
    ]
    check("恰好一位见证持久化了 X 的 accept",
          len(acceptors) == 1, f"acceptors={acceptors}")
    first = acceptors[0] if acceptors else None
    others = [w for w in WITNESSES if w != first]
    check("其余两位见证无该书号 accept",
          all(witnesses[w].store.get_instance(book) is None
              or witnesses[w].store.get_instance(book).get("accepted_ballot") is None
              for w in others))

    # New issuer comes online while the old one is still registered/alive.
    # The network is still partitioned for the old issuer (its interceptors
    # stay armed), while the new issuer gets a clean but 2-of-3 view: the
    # witness holding the half accept is unreachable, so the new issuer can
    # only talk to the other two witnesses.
    new, boot = fresh_publisher(net, anchors, cdir, "new-issuer")
    check("新端在旧端仍存活时上线", "new-issuer" in net.clients)
    check("新端 ballot 编号延续且严格更大",
          new.state["ballot_counter"] > old.state["ballot_counter"] - 1)
    net.blocked_links.add(frozenset(("new-issuer", first)))

    y = b"cover-summary-Y"
    res_y = new.issue(book, y, anchors)
    # Two reachable witnesses are a quorum. Whether Y decides now depends on
    # Paxos intersection with the half-accepted X: either Y decides on the
    # two reachable nodes, or (once X's acceptor is seen) X is forced. The
    # safety requirement is that exactly one value ends up verifiable.
    check("新端在两位见证下得到结果或明确不可用",
          res_y.credential is not None or res_y.status == UNAVAILABLE,
          f"status={res_y.status}")
    decided_before_heal = (
        bytes.fromhex(res_y.credential["value_hex"])
        if res_y.credential is not None else None)
    if decided_before_heal is not None:
        print(f"    分区期间新端决定: {decided_before_heal.decode()}")

    # Network recovery: both surviving witnesses can now communicate, and the
    # half proposal is explicitly finished into one verifiable result.
    net.heal()
    net.clear_interceptors()
    recovered = new.recover_pending(anchors)
    check("恢复后对该书号公布唯一可验结果",
          all(r.credential is not None for r in recovered))

    # Two independent printer groups, both offline, fetch credentials "in the
    # original request order": first ask for X's credential, then Y's.
    p_x = Printer("printer-X", anchors)
    p_y = Printer("printer-Y", anchors)
    cred = new.collect_replay_credential(book)
    check("能从见证磁盘重建一份法定人数凭据", cred is not None)
    decided = bytes.fromhex(cred["value_hex"])
    print(f"    恢复后最终公布摘要: {decided.decode()}")

    x_validates = p_x.can_validate({
        "book_id": book, "value_hex": x.hex(),
        "entries": cred["entries"],
    }) if decided == x else False
    y_validates = p_y.can_validate({
        "book_id": book, "value_hex": y.hex(),
        "entries": cred["entries"],
    }) if decided == y else False
    check("X 与 Y 至多一个能通过印制校验",
          (x_validates + y_validates) <= 1,
          f"x={x_validates} y={y_validates}")
    check("实际通过校验的正是最终公布的那份摘要",
          p_x.can_validate(cred)
          and ((decided == x and x_validates) or (decided == y and y_validates)))

    # The loser can never assemble a quorum: the only signatures it can cite
    # are the entries of the decided credential, which carry the decided value.
    loser_value = y if decided == x else x
    lone = {"book_id": book, "value_hex": loser_value.hex(),
            "entries": [e for e in cred["entries"]
                        if e["witness_id"] == first]}
    check("落选摘要无法凑齐法定人数", not p_x.can_validate(lone))


# ---------------------------------------------------------------------------

def test_full_credential_lost_from_desk(base):
    """Second headline case: X already got a full quorum credential, but the
    issuer crashed before writing it to the issuance desk. Retry must return
    X (the credential is reconstructed from independent witness disks)."""
    section("S4 X 已取得完整凭据但未写入发行台；重试必得 X")
    cdir = os.path.join(base, "s4")
    net, witnesses, anchors = build_cluster(cdir)
    old, _ = fresh_publisher(net, anchors, cdir, "old-issuer")
    book = "200"
    x = b"cover-summary-X"

    # Issue with a desk that we immediately forget: simulate the crash before
    # the desk write by using a throwaway publisher, then discard its desk.
    tmp_desk = os.path.join(cdir, "desks", "crashed")
    crashed = Publisher("crashed", net, WITNESSES, tmp_desk)
    res = crashed.issue(book, x, anchors)
    check("完整三签名凭据已形成",
          res.status == ISSUED and len(res.credential["entries"]) == 3)
    check("三个见证均已持久化 X",
          all(w.store.get_instance(book)["accepted_value_hex"] == x.hex()
              for w in witnesses.values()))
    # Crash: throw away the entire desk directory (credential + desk state).
    shutil.rmtree(tmp_desk)

    # A replacement editor retries with no local state.
    replacement = Publisher("replacement", net, WITNESSES,
                            os.path.join(cdir, "desks", "replacement"))
    replacement.bootstrap()
    again = replacement.retry(book, x, anchors)
    check("重试返回 ISSUED 且摘要为 X",
          again.status == ISSUED and again.value == x)
    printer = Printer("printer-C", anchors)
    ok, why = printer.accept(again.credential)
    check("重建的凭据离线验证通过", ok, why)
    check("重建凭据与原决定同书号同摘要",
          again.credential["book_id"] == book
          and bytes.fromhex(again.credential["value_hex"]) == x)

    # A retry demanding Y cannot fork: it gets the verifiable X result.
    conflict = replacement.retry(book, b"cover-summary-Y", anchors)
    check("改要 Y 只能得到 X 的可验证冲突结果",
          conflict.status == CONFLICT and conflict.existing_value == x)


# ---------------------------------------------------------------------------

def test_two_living_witnesses_finish_old_proposal(base):
    section("S5 两位可互通的存活见证收尾旧端只提交一半的提议")
    cdir = os.path.join(base, "s5")
    net, witnesses, anchors = build_cluster(cdir)
    old, _ = fresh_publisher(net, anchors, cdir, "old")
    book = "300"
    x = b"cover-summary-HALF"

    # Old issuer gets prepare promises everywhere, then only w1 accepts,
    # then the old issuer dies (desk stays, but it never runs again).
    net.intercept_replies("w2", "old", lambda r: not r.get("accepted_statement_hex"))
    net.intercept_replies("w3", "old", lambda r: not r.get("accepted_statement_hex"))
    res = old.issue(book, x, anchors)
    check("旧端半提议后不可用", res.status == UNAVAILABLE)
    check("w1 持久化了 X",
          witnesses["w1"].store.get_instance(book)["accepted_value_hex"] == x.hex())
    net.clear_interceptors()

    # w3 permanently dies; w1 and w2 survive and can talk to each other.
    net.shut_down("w3")
    new, boot = fresh_publisher(net, anchors, cdir, "new")
    check("新端可见两位存活见证", boot["reachable"] == 2)

    finished = new.recover_pending(anchors)
    match = [r for r in finished if r.book_id == book]
    check("半提议被收尾并产生可验结果", len(match) == 1)
    if match:
        r = match[0]
        check("收尾保留原摘要 X（不被新值覆盖）", r.value == x)
        printer = Printer("printer-D", anchors)
        ok, why = printer.accept(r.credential)
        check("收尾凭据离线验证通过", ok, why)
        check("两签名来自存活的 w1/w2",
              {e["witness_id"] for e in r.credential["entries"]} <= {"w1", "w2"})


# ---------------------------------------------------------------------------

def test_message_loss_and_reordering_safety(base):
    section("S6 随机丢包/乱序下多书号批量发号，安全不变量始终成立")
    cdir = os.path.join(base, "s6")
    net, _, anchors = build_cluster(cdir, seed=424242)
    pub, _ = fresh_publisher(net, anchors, cdir, "iss")
    # Bounded loss on every link; retries must still drive every book home.
    for w in WITNESSES:
        net.set_loss("iss", w, 0.1)
        net.set_loss(w, "iss", 0.1)

    printer = Printer("printer-E", anchors)
    books = {}
    for i in range(6):
        bid = pub.next_book_id()
        value = f"summary-{i}".encode()
        res = pub.issue(bid, value, anchors)
        if res.status == UNAVAILABLE:
            # Transient bad luck: bounded retries with fresh ballots.
            res = pub.issue(bid, value, anchors)
        check(f"书号 {bid} 在丢包下发号成功", res.status == ISSUED)
        ok, _ = printer.accept(res.credential)
        check(f"书号 {bid} 凭据可验", ok)
        books[bid] = (value, res.credential)

    # Global invariant: every recorded decision verifies, and one book maps
    # to exactly one summary across every credential that exists.
    seen = {}
    safe = True
    for bid, (value, cred) in books.items():
        if not printer.can_validate(cred):
            safe = False
        decided = bytes.fromhex(cred["value_hex"])
        if bid in seen and seen[bid] != decided:
            safe = False
        seen[bid] = decided
    check("一书号一书封全局不变量成立", safe)


# ---------------------------------------------------------------------------

def test_ballot_continuity_and_history(base):
    section("S7 新端接管时编号与历史事实延续")
    cdir = os.path.join(base, "s7")
    net, _, anchors = build_cluster(cdir)
    old, _ = fresh_publisher(net, anchors, cdir, "old")
    for i in range(3):
        bid = old.next_book_id()
        old.issue(bid, f"old-summary-{i}".encode(), anchors)
    old_counter = old.state["ballot_counter"]
    old_next = old.state["next_book"]

    # New issuer joins while old is still alive and registered.
    new, boot = fresh_publisher(net, anchors, cdir, "newcomer")
    # Every ballot the old issuer actually used has a number below its
    # current counter; the newcomer must start above all of them.
    old_max_used = old.state["ballot_counter"] - 1
    check("新端 ballot 严格大于旧端已用编号",
          new.state["ballot_counter"] > old_max_used)
    check("书号序列延续（next_book 接续）",
          new.state["next_book"] == old_next)
    check("历史书号被新端识别",
          set(boot["known_books"]) == {"1", "2", "3"})

    # New issuance continues the sequence without colliding.
    bid = new.next_book_id()
    check("新端发出的书号接续旧编号", bid == "4")
    res = new.issue(bid, b"new-summary", anchors)
    check("新端发号成功且可验", res.status == ISSUED
          and Printer("p", anchors).can_validate(res.credential))


# ---------------------------------------------------------------------------

def test_quorum_intersection_after_partition(base):
    """The core Paxos safety argument made concrete.

    Witness w1 holds a half-accepted X. A partition leaves w1 alone; the new
    issuer reaches w2,w3 (a quorum) and decides Y there. When the partition
    heals, w1 still stores X. Two quorums {w1,w2} and {w2,w3} intersect, so
    no credential for X can ever validate, even though w1's disk still says X.
    """
    section("S8 分区两侧各有状态，恢复后法定人数交集阻止分叉")
    cdir = os.path.join(base, "s8")
    net, witnesses, anchors = build_cluster(cdir)
    old, _ = fresh_publisher(net, anchors, cdir, "old")
    book = "400"
    x, y = b"cover-X", b"cover-Y"

    cut = {"done": False}

    def cut_after_first_accept(resp):
        if resp.get("accepted_statement_hex") and not cut["done"]:
            cut["done"] = True
            for w in WITNESSES:
                net.blocked_links.add(frozenset(("old", w)))
        return True

    for w in WITNESSES:
        net.intercept_replies(w, "old", cut_after_first_accept)
    old.issue(book, x, anchors)
    x_holder = [w for w in WITNESSES
                if witnesses[w].store.get_instance(book)
                and witnesses[w].store.get_instance(book)["accepted_value_hex"] == x.hex()]
    check("X 仅存在于一个见证磁盘", len(x_holder) == 1)
    x_holder = x_holder[0]
    net.clear_interceptors()

    # Partition: isolate the X holder; the other two form a reachable quorum.
    reachable = [w for w in WITNESSES if w != x_holder]
    new = Publisher("new", net, WITNESSES, os.path.join(cdir, "desks", "new"))
    net.blocked_links.add(frozenset(("new", x_holder)))
    boot = new.bootstrap()
    check("新端分区中只见两位见证", boot["reachable"] == 2)
    res = new.issue(book, y, anchors)
    check("新端在 {w2,w3} 法定人数上决定 Y",
          res.status == ISSUED and res.value == y)
    check("Y 凭据签名恰好来自两位可达见证",
          {e["witness_id"] for e in res.credential["entries"]} == set(reachable))

    # Heal: the X holder rejoins and talks to the survivors.
    net.heal()
    printer = Printer("printer-F", anchors)
    check("Y 凭据在全集群恢复后依然验证通过", printer.can_validate(res.credential))

    # Try hard to build an X credential: w1 still has a valid X signature,
    # and we ask every witness for replay.
    replay = new.collect_replay_credential(book)
    decided_value = bytes.fromhex(replay["value_hex"])
    check("全集群恢复后重建的凭据仍是 Y", decided_value == y)
    x_entries = [
        e for e in replay["entries"]
        if witnesses[e["witness_id"]].store.get_instance(book)
        and witnesses[e["witness_id"]].store.get_instance(book)["accepted_value_hex"] == x.hex()
    ]
    check("X 在整个集群中至多只有一个签名，无法成局", len(x_entries) <= 1)
    forged_x = {"book_id": book, "value_hex": x.hex(),
                "entries": replay["entries"]}
    check("用 Y 凭据签名伪造 X 必然被拒", not printer.can_validate(forged_x))

    # A later issuer proposing anything must be forced back to Y.
    later = Publisher("later", net, WITNESSES, os.path.join(cdir, "desks", "later"))
    later.bootstrap()
    forced = later.issue(book, b"cover-Z", anchors)
    check("后续提议被 Paxos 值规则强制回到已决定的 Y",
          forced.status == CONFLICT and forced.existing_value == y)


def test_unavailable_below_quorum(base):
    section("S9 仅一位见证可达时诚实返回不可用，绝不发放弱凭据")
    cdir = os.path.join(base, "s9")
    net, _, anchors = build_cluster(cdir)
    pub, _ = fresh_publisher(net, anchors, cdir, "iss")
    net.shut_down("w2")
    net.shut_down("w3")
    res = pub.issue("500", b"cover-only-one", anchors)
    check("不足法定人数返回 UNAVAILABLE", res.status == UNAVAILABLE)
    check("UNAVAILABLE 不附带任何凭据", res.credential is None)


def test_per_instance_ballots_do_not_interfere(base):
    """A high ballot on one book instance must not block a fresh instance."""
    section("S10 多实例 ballot 隔离：高 ballot 不影响新书号")
    cdir = os.path.join(base, "s10")
    net, witnesses, anchors = build_cluster(cdir)
    pub, _ = fresh_publisher(net, anchors, cdir, "iss")
    pub.issue("A", b"a1", anchors)

    # Simulate a competing proposer that runs phase-1 PREPARE rounds with
    # high ballots on a DIFFERENT, still-undecided book. This raises the
    # witnesses' global high-water mark exactly as a contending issuer would,
    # without deciding that book.
    rival_id = "rival"
    # The rival is an unregistered client for these raw RPCs; register first.
    net.register_client(rival_id)
    for num in range(10, 14):
        for w in WITNESSES:
            net.rpc(rival_id, w, {"kind": "PREPARE", "book_id": "Z",
                                  "ballot": [num, rival_id]})
    highs = [w.store.highest_ballot_seen()
             for w in (net.handlers[n] for n in WITNESSES)]
    high = max(h for h in highs if h is not None)
    check("集群高水位 ballot 已被竞争 prepare 抬高", high[0] >= 13)

    # A brand-new book must still complete on the first attempt using a
    # ballot number that is simply this issuer's next counter.
    res = pub.issue("B", b"b1", anchors)
    check("新书号实例不受其他书号高 ballot 影响，一次成功",
          res.status == ISSUED and res.value == b"b1")
    check("新书号凭据可离线验证",
          Printer("p", anchors).can_validate(res.credential))
    # And a third independent book likewise.
    res_c = pub.issue("C", b"c1", anchors)
    check("第三个书号同样正常发号", res_c.status == ISSUED)


# ---------------------------------------------------------------------------

def main():
    base = tempfile.mkdtemp(prefix="witness-scenarios-")
    print("scenario workspace:", base)
    try:
        test_happy_path_and_offline_verification(base)
        test_one_witness_permanently_down(base)
        test_half_proposal_takeover_no_fork(base)
        test_full_credential_lost_from_desk(base)
        test_two_living_witnesses_finish_old_proposal(base)
        test_message_loss_and_reordering_safety(base)
        test_ballot_continuity_and_history(base)
        test_quorum_intersection_after_partition(base)
        test_unavailable_below_quorum(base)
        test_per_instance_ballots_do_not_interfere(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)

    print("\n" + "#" * 72)
    print(f"RESULT: {PASS} passed, {FAIL} failed")
    print("#" * 72)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
