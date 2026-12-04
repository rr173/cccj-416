"""End-to-end tests for the print-quota ledger and cross-factory transfer service.

Run:  python3 tests/test_quota.py

Sections Q1-Q13 map directly to the brief:
  Q1  配置契约：书号/摘要/印量上限/各厂份额合计=上限；每厂独立落盘
  Q2  印单：现有凭据验证书号+摘要；各项份额都足才整单占用（原子性）；
      同号同内容重试、改内容拒绝
  Q3  印机分批：唯一批次号、不超印、回执丢失后同号重试取回原回执、机器重启
  Q4  完结结算：确认实际印数+停止后才返还未印；双重启后续办；结算幂等
  Q5  提前停印/印机失联：未确认停止前份额继续锁定；无关可用份额照常使用；
      恢复后凭原单号结算；停印后新批次被拒；停止回包丢失重试
  Q6  移交整单：发出即锁、接收整单入账后才可用、接收后可印制、幂等/改内容拒绝
  Q7  取消：整单退回发出厂、通知收敛、重复取消幂等
  Q8  取消/接收交错竞态：两种确定顺序 + 随机多种子；回包丢失；分区 WAIT 不超时退回
  Q9  台账/印机重启 + 断链恢复后凭原移交单续办，只需两厂在线
  Q10 已取得额度继续印制 + 再移交第三厂（链式），全局守恒精确到册
  Q11 迟到/重复请求收敛
  Q12 随机对抗混合浸泡（丢包/隔离/回包拦截/重启），终态全部收敛且守恒
  Q13 服务入口与持久化文件冒烟
  Q14 台账与印机分别独立重启（同网络替换处理器）后续办
"""

import os
import random
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from witness.cluster import build_cluster
from witness.publisher import Publisher, ISSUED
from witness.printworks import (
    setup_environment,
    reopen_environment,
    PrintService,
)
from witness.quota import ConfigError, WAIT, RECEIVED, RETURNED, SETTLED

WITNESSES = ["w1", "w2", "w3"]
PASS = 0
FAIL = 0


def check(name, condition, detail=""):
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name} {detail}")


def section(title):
    print("\n" + "=" * 74)
    print(title)
    print("=" * 74)


# -- shared helpers ---------------------------------------------------------

def issue_credentials(base, books, seed=100):
    """Run the EXISTING witness service to issue (book, summary) credentials.

    Returns (trust_anchors, {book_id: credential}). The quota network is a
    separate simulated network; credentials are verified offline.
    """
    cdir = os.path.join(base, "witness-cluster")
    net, _w, anchors = build_cluster(cdir, seed=seed)
    pub = Publisher("quota-issuer", net, WITNESSES, os.path.join(cdir, "desk"))
    boot = pub.bootstrap()
    assert boot["reachable"] == 3, boot
    creds = {}
    for book_id, value in books:
        res = pub.issue(book_id, value, anchors)
        assert res.status == ISSUED, f"issue {book_id}: {res.status}"
        creds[book_id] = res.credential
    return anchors, creds


def spec_3factories(books, machines=None):
    """books: list of (book_id, value_bytes, cap, {fid: share})."""
    factories = ["F1", "F2", "F3"]
    if machines is None:
        machines = [{"id": f"M{i+1}", "factory": f}
                    for i, f in enumerate(factories)]
    return {
        "factories": factories,
        "machines": machines,
        "books": {b: {"value": v, "cap": cap, "shares": sh}
                  for b, v, cap, sh in books},
    }


def new_service(base, name, spec, anchors, seed=7):
    qdir = os.path.join(base, name, "quota")
    return setup_environment(qdir, spec, anchors, seed=seed), qdir


def provision(svc, creds, fids=None):
    report = svc.install_credentials(creds, fids)
    for fid, per_book in report.items():
        for book, r in per_book.items():
            assert r.get("ok"), f"credential install {fid}/{book}: {r}"
    return report


def book_bucket(svc, fid, book):
    return svc.query_factory(fid)["factory"]["books"][book]


# -- Q1 ---------------------------------------------------------------------

def test_config_contract_and_independent_disks(base):
    section("Q1 配置契约：份额合计=上限；每厂独立落盘、初始台账正确")
    anchors, creds = issue_credentials(
        os.path.join(base, "q1"),
        [("Q1-B1", b"q1-cover-1"), ("Q1-B2", b"q1-cover-2")], seed=11)
    spec = spec_3factories([
        ("Q1-B1", b"q1-cover-1", 100, {"F1": 50, "F2": 30, "F3": 20}),
        ("Q1-B2", b"q1-cover-2", 60, {"F1": 20, "F2": 25, "F3": 15}),
    ])
    svc, qdir = new_service(base, "q1", spec, anchors, seed=12)
    provision(svc, creds)

    check("Q1-B1 F1 初始可用=50", book_bucket(svc, "F1", "Q1-B1")["available"] == 50)
    check("Q1-B1 F2 初始可用=30", book_bucket(svc, "F2", "Q1-B1")["available"] == 30)
    check("Q1-B1 F3 初始可用=20", book_bucket(svc, "F3", "Q1-B1")["available"] == 20)
    check("Q1-B2 F2 初始可用=25", book_bucket(svc, "F2", "Q1-B2")["available"] == 25)
    check("初始占用/已印/移交均为 0",
          all(b[k] == 0 for f in ("F1", "F2", "F3")
              for b in (book_bucket(svc, f, "Q1-B1"),
                        book_bucket(svc, f, "Q1-B2"))
              for k in ("order_reserved", "printed_confirmed",
                        "transfer_out_pending", "transfer_in_pending")))
    cons = svc.conservation()
    check("全局四桶之和=上限", cons["ok"], str(cons.get("books", {})))

    # Independent durable directories.
    for fid in ("F1", "F2", "F3"):
        check(f"{fid} 台账独立落盘 ledger.json",
              os.path.exists(os.path.join(qdir, "factories", fid, "ledger",
                                          "ledger.json")))
    for mid in ("M1", "M2", "M3"):
        check(f"印机 {mid} 独立落盘 machine.json",
              os.path.exists(os.path.join(qdir, "machines", mid, "machine.json")))
    check("配置文件 config.json 落盘", os.path.exists(os.path.join(qdir, "config.json")))

    # Configuration rejection cases.
    bad_sum = spec_3factories([
        ("X", b"x", 100, {"F1": 40, "F2": 30, "F3": 20})])  # sums 90
    try:
        setup_environment(os.path.join(base, "q1-bad1"), bad_sum, anchors)
        check("份额合计≠上限被拒绝", False)
    except ConfigError:
        check("份额合计≠上限被拒绝", True)

    bad_neg = spec_3factories([
        ("X", b"x", 100, {"F1": -1, "F2": 50, "F3": 51})])
    try:
        setup_environment(os.path.join(base, "q1-bad2"), bad_neg, anchors)
        check("负份额被拒绝", False)
    except ConfigError:
        check("负份额被拒绝", True)

    bad_machine = spec_3factories(
        [("X", b"x", 10, {"F1": 10, "F2": 0, "F3": 0})],
        machines=[{"id": "MX", "factory": "NOPE"}])
    try:
        setup_environment(os.path.join(base, "q1-bad3"), bad_machine, anchors)
        check("印机引用未知厂被拒绝", False)
    except ConfigError:
        check("印机引用未知厂被拒绝", True)

    dup_machine = spec_3factories(
        [("X", b"x", 10, {"F1": 10, "F2": 0, "F3": 0})],
        machines=[{"id": "M1", "factory": "F1"},
                  {"id": "M1", "factory": "F2"}])
    try:
        setup_environment(os.path.join(base, "q1-bad4"), dup_machine, anchors)
        check("重复印机编号被拒绝", False)
    except ConfigError:
        check("重复印机编号被拒绝", True)


# -- Q2 ---------------------------------------------------------------------

def test_order_credential_gate_atomic_reservation_idempotency(base):
    section("Q2 印单：凭据验证书号摘要；整单原子占用；同号同内容重试/改内容拒绝")
    anchors, creds = issue_credentials(
        os.path.join(base, "q2"),
        [("Q2-B1", b"q2-cover-one"), ("Q2-B2", b"q2-cover-two")], seed=21)
    spec = spec_3factories([
        ("Q2-B1", b"q2-cover-one", 100, {"F1": 60, "F2": 40, "F3": 0}),
        ("Q2-B2", b"q2-cover-two", 50, {"F1": 20, "F2": 30, "F3": 0}),
    ])
    svc, _qdir = new_service(base, "q2", spec, anchors, seed=22)
    # Provision only F1/F2; F3 has a zero share and no credential.
    provision(svc, creds, fids=["F1", "F2"])

    r = svc.create_order("F1", "F1-PO-Q2-1",
                         {"Q2-B1": 10, "Q2-B2": 5}, machine_id="M1")
    check("正常印单整单占用成功", r.get("ok") and r["order"]["state"] == "RESERVED",
          str(r))
    b1 = book_bucket(svc, "F1", "Q2-B1")
    b2 = book_bucket(svc, "F1", "Q2-B2")
    check("Q2-B1 可用 60→50、占用 10",
          b1["available"] == 50 and b1["order_reserved"] == 10, str(b1))
    check("Q2-B2 可用 20→15、占用 5",
          b2["available"] == 15 and b2["order_reserved"] == 5, str(b2))
    check("占用后全局守恒", svc.conservation()["ok"])

    # Credential gates.
    forged = dict(creds["Q2-B1"])
    forged["value_hex"] = b"q2-cover-FORGED".hex()
    fi = svc.install_credential("F1", "Q2-B1", forged)
    check("篡改摘要的凭据安装被拒", not fi.get("ok")
          and fi.get("code") == "CREDENTIAL_INVALID", str(fi)[:160])

    wrong_book = svc.install_credential("F1", "Q2-B1", creds["Q2-B2"])
    check("用另一书号/摘要的凭据充当 Q2-B1 被拒",
          not wrong_book.get("ok")
          and wrong_book.get("code") == "CREDENTIAL_INVALID", str(wrong_book)[:160])

    miss = svc.create_order("F3", "F3-PO-NO-CRED", {"Q2-B1": 1}, machine_id="M3")
    check("未安装凭据的厂开单返回 CREDENTIAL_MISSING",
          not miss.get("ok") and miss.get("code") == "CREDENTIAL_MISSING", str(miss))
    check("凭据缺失不改动任何份额",
          book_bucket(svc, "F3", "Q2-B1")["available"] == 0)

    # Atomicity: one over-quota line must reserve NOTHING (including good line).
    bad = svc.create_order("F1", "F1-PO-Q2-BAD",
                           {"Q2-B1": 5, "Q2-B2": 999}, machine_id="M1")
    check("含超额行的印单被拒 INSUFFICIENT_QUOTA",
          not bad.get("ok") and bad.get("code") == "INSUFFICIENT_QUOTA", str(bad))
    check("原子性：合格行 Q2-B1 的 5 册未被预留",
          book_bucket(svc, "F1", "Q2-B1")["available"] == 50
          and book_bucket(svc, "F1", "Q2-B1")["order_reserved"] == 10)
    check("原子性：Q2-B2 余额未变",
          book_bucket(svc, "F1", "Q2-B2")["available"] == 15
          and book_bucket(svc, "F1", "Q2-B2")["order_reserved"] == 5)

    over = svc.create_order("F1", "F1-PO-Q2-OVER", {"Q2-B1": 1000}, machine_id="M1")
    check("单行超份额被拒", not over.get("ok")
          and over.get("code") == "INSUFFICIENT_QUOTA")

    zero = svc.create_order("F1", "F1-PO-Q2-ZERO", {"Q2-B1": 0}, machine_id="M1")
    check("0 册正整数约束被拒", not zero.get("ok")
          and zero.get("code") in ("BAD_REQUEST", "LEDGER_EXCEPTION"), str(zero))

    # Idempotency / content identity.
    before = (book_bucket(svc, "F1", "Q2-B1"), book_bucket(svc, "F1", "Q2-B2"))
    retry = svc.create_order("F1", "F1-PO-Q2-1",
                             {"Q2-B2": 5, "Q2-B1": 10}, machine_id="M1")
    check("同号同内容（行序不同）重试返回原单且 replayed",
          retry.get("ok") and retry.get("replayed") is True
          and retry["order"]["order_id"] == "F1-PO-Q2-1", str(retry))
    after = (book_bucket(svc, "F1", "Q2-B1"), book_bucket(svc, "F1", "Q2-B2"))
    check("重试不二次占用", before == after)

    mismatch = svc.create_order("F1", "F1-PO-Q2-1",
                               {"Q2-B1": 11, "Q2-B2": 5}, machine_id="M1")
    check("同号改内容被拒 CONTENT_MISMATCH",
          not mismatch.get("ok") and mismatch.get("code") == "CONTENT_MISMATCH",
          str(mismatch))
    got = svc.query_order("F1", "F1-PO-Q2-1")
    check("按单号查到原印单确定内容（仍为 10/5）",
          got.get("ok") and got["order"]["items"]
          == [{"book_id": "Q2-B1", "copies": 10},
              {"book_id": "Q2-B2", "copies": 5}])


# -- Q3 ---------------------------------------------------------------------

def test_batches_unique_no_overprint_lost_receipt_restart(base):
    section("Q3 印机分批：唯一批次号/不超印/回执丢失取回原回执/机器重启")
    anchors, creds = issue_credentials(
        os.path.join(base, "q3"), [("Q3-B1", b"q3-cover")], seed=31)
    spec = spec_3factories([
        ("Q3-B1", b"q3-cover", 40, {"F1": 40, "F2": 0, "F3": 0})])
    svc, qdir = new_service(base, "q3", spec, anchors, seed=32)
    provision(svc, creds, fids=["F1"])

    oid = "F1-PO-Q3"
    check("开单 10 册",
          svc.create_order("F1", oid, {"Q3-B1": 10}, "M1").get("ok"))

    b1 = svc.print_batch("F1", oid, "F1-M1-Q3-B1", {"Q3-B1": 4})
    check("批次1 成功并返回回执",
          b1.get("ok") and b1["receipt"]["batch_id"] == "F1-M1-Q3-B1"
          and b1["receipt"]["seq"] == 1, str(b1))
    b2 = svc.print_batch("F1", oid, "F1-M1-Q3-B2", {"Q3-B1": 3})
    check("批次2 成功（累计 7）", b2.get("ok"))
    over = svc.print_batch("F1", oid, "F1-M1-Q3-OVER", {"Q3-B1": 4})
    check("会超印的批次被拒 OVERPRINT",
          not over.get("ok") and over.get("code") == "OVERPRINT", str(over))
    st = svc.machine_status("M1", oid, fid="F1")
    check("超印批次未落盘，机器累计仍为 7",
          st["printed"] == {"Q3-B1": 7} and len(st["batches"]) == 2, str(st))
    rb = svc.net.rpc("factory-F1", "machine-M1",
                     {"kind": "MACHINE_RECEIPT", "batch_id": "F1-M1-Q3-OVER"})
    check("被拒批次无原回执", not rb.get("ok") and rb.get("code") == "UNKNOWN_BATCH")

    b3 = svc.print_batch("F1", oid, "F1-M1-Q3-B3", {"Q3-B1": 3})
    check("恰好印满 10 的批次成功", b3.get("ok"))
    over2 = svc.print_batch("F1", oid, "F1-M1-Q3-B4", {"Q3-B1": 1})
    check("印满后再批被拒 OVERPRINT",
          not over2.get("ok") and over2.get("code") == "OVERPRINT")

    # Same batch id + same content replays the original receipt.
    b2_retry = svc.print_batch("F1", oid, "F1-M1-Q3-B2", {"Q3-B1": 3})
    check("同批次号同内容重试取回原回执（replayed）",
          b2_retry.get("ok") and b2_retry.get("replayed") is True
          and b2_retry["receipt"]["seq"] == 2, str(b2_retry))
    st = svc.machine_status("M1", oid, fid="F1")
    check("重试不产生重复批次", len(st["batches"]) == 3)
    b2_change = svc.print_batch("F1", oid, "F1-M1-Q3-B2", {"Q3-B1": 4})
    check("同批次号改内容被拒 CONTENT_MISMATCH",
          not b2_change.get("ok")
          and b2_change.get("code") == "CONTENT_MISMATCH", str(b2_change))

    # Lost receipt: machine durably printed, reply swallowed once.
    oid2 = "F1-PO-Q3-LOST"
    svc.create_order("F1", oid2, {"Q3-B1": 6}, "M1")
    lost_id = "F1-M1-Q3-LOST"
    armed = {"done": False}

    def swallow_lost(resp):
        rcpt = resp.get("receipt")
        if rcpt and rcpt.get("batch_id") == lost_id and not armed["done"]:
            armed["done"] = True
            return False  # swallow the reply after durable handling
        return True

    svc.net.intercept_replies("machine-M1", "factory-F1", swallow_lost)
    call = svc.print_batch("F1", oid2, lost_id, {"Q3-B1": 6})
    check("回执丢失时调用方得到 UNREACHABLE（不假定成败）",
          not call.get("ok") and call.get("code") == "UNREACHABLE", str(call))
    svc.net.clear_interceptors()
    st2 = svc.machine_status("M1", oid2, fid="F1")
    check("回执丢失但印机已持久记录该批次（印成事实保留）",
          st2["printed"] == {"Q3-B1": 6} and len(st2["batches"]) == 1)
    again = svc.print_batch("F1", oid2, lost_id, {"Q3-B1": 6})
    check("同号重试重新取得原回执",
          again.get("ok") and again.get("replayed") is True
          and again["receipt"]["batch_id"] == lost_id, str(again))
    direct = svc.net.rpc("factory-F1", "machine-M1",
                         {"kind": "MACHINE_RECEIPT", "batch_id": lost_id})
    check("MACHINE_RECEIPT 可单独取回原回执",
          direct.get("ok") and direct["receipt"]["lines"] == [
              {"book_id": "Q3-B1", "copies": 6}])

    # Machine + ledger restart from independent disks.
    svc2 = reopen_environment(qdir, anchors, seed=33)
    st3 = svc2.machine_status("M1", oid, fid="F1")
    check("印机重启后批次记录与累计印数延续",
          st3.get("ok") and st3["printed"] == {"Q3-B1": 10}
          and {b["batch_id"] for b in st3["batches"]}
          == {"F1-M1-Q3-B1", "F1-M1-Q3-B2", "F1-M1-Q3-B3"})
    rcpt = svc2.net.rpc("factory-F1", "machine-M1",
                        {"kind": "MACHINE_RECEIPT", "batch_id": "F1-M1-Q3-B1"})
    check("重启后原回执仍可取得且内容一致",
          rcpt.get("ok") and rcpt["receipt"]["lines"] == [
              {"book_id": "Q3-B1", "copies": 4}])
    oq = svc2.query_order("F1", oid)
    check("台账重启后印单仍为 RESERVED（未结算，额度继续锁定）",
          oq.get("ok") and oq["order"]["state"] == "RESERVED")


# -- Q4 ---------------------------------------------------------------------

def test_settlement_reconcile_restart_idempotent(base):
    section("Q4 完结结算：按印机实印返还未印；双重启续办；结算幂等；回包丢失")
    anchors, creds = issue_credentials(
        os.path.join(base, "q4"),
        [("Q4-B1", b"q4-cover-1"), ("Q4-B2", b"q4-cover-2")], seed=41)
    spec = spec_3factories([
        ("Q4-B1", b"q4-cover-1", 80, {"F1": 50, "F2": 20, "F3": 10}),
        ("Q4-B2", b"q4-cover-2", 40, {"F1": 30, "F2": 10, "F3": 0}),
    ])
    svc, qdir = new_service(base, "q4", spec, anchors, seed=42)
    provision(svc, creds, fids=["F1"])

    oid = "F1-PO-Q4-1"
    svc.create_order("F1", oid, {"Q4-B1": 10, "Q4-B2": 8}, "M1")
    svc.print_batch("F1", oid, "Q4-B1", {"Q4-B1": 4})
    svc.print_batch("F1", oid, "Q4-B2", {"Q4-B1": 2, "Q4-B2": 3})
    svc.print_batch("F1", oid, "Q4-B3", {"Q4-B2": 5})
    # Actual machine totals: B1=6, B2=8 -> unprinted B1=4, B2=0.

    # Restart ledger AND machine before settlement.
    svc2 = reopen_environment(qdir, anchors, seed=43)
    s = svc2.settle_order("F1", oid)
    check("双重启后凭原单号结算成功", s["status"] == SETTLED, str(s)[:200])
    stl = s["order"]["settlement"]
    check("结算采用印机持久实印 {B1:6,B2:8}",
          stl["printed"] == {"Q4-B1": 6, "Q4-B2": 8}, str(stl["printed"]))
    check("未印部分返还 {B1:4,B2:0}",
          stl["released"] == {"Q4-B1": 4, "Q4-B2": 0}, str(stl["released"]))
    check("结算附带全部 3 张原回执",
          [b["batch_id"] for b in stl["batches"]]
          == ["Q4-B1", "Q4-B2", "Q4-B3"])
    b1 = book_bucket(svc2, "F1", "Q4-B1")
    b2 = book_bucket(svc2, "F1", "Q4-B2")
    check("Q4-B1 结算后 available=44、reserved=0、printed=6",
          b1["available"] == 44 and b1["order_reserved"] == 0
          and b1["printed_confirmed"] == 6, str(b1))
    check("Q4-B2 结算后 available=22、reserved=0、printed=8",
          b2["available"] == 22 and b2["order_reserved"] == 0
          and b2["printed_confirmed"] == 8, str(b2))
    check("结算后全局守恒", svc2.conservation()["ok"])

    # Machine receipts are the same permanent facts.
    mst = svc2.machine_status("M1", oid, fid="F1")
    check("台账结算回执与印机记录逐张一致",
          [(b["batch_id"], b["lines"]) for b in mst["batches"]]
          == [(b["batch_id"], b["lines"]) for b in stl["batches"]])

    # Repeated settlement never refunds twice.
    avail_before = book_bucket(svc2, "F1", "Q4-B1")["available"]
    s_again = svc2.settle_order("F1", oid)
    check("重复结算幂等返回 SETTLED", s_again["status"] == SETTLED)
    check("重复结算不二次返还",
          book_bucket(svc2, "F1", "Q4-B1")["available"] == avail_before)

    # Lost SETTLE_APPLY reply: ledger still settles durably; caller recovers.
    oid2 = "F1-PO-Q4-2"
    svc2.create_order("F1", oid2, {"Q4-B1": 5}, "M1")
    svc2.print_batch("F1", oid2, "Q4-B4", {"Q4-B1": 2})
    armed = {"done": False}

    def swallow_apply(resp):
        order = resp.get("order") or {}
        if order.get("state") == SETTLED and not armed["done"]:
            armed["done"] = True
            return False
        return True

    svc2.net.intercept_replies("factory-F1", "factory-F1", swallow_apply)
    s2 = svc2.settle_order("F1", oid2)
    svc2.net.clear_interceptors()
    check("结算回包丢失后仍得到确定 SETTLED（内部查询收敛）",
          s2["status"] == SETTLED, str(s2)[:200])
    check("回包丢失场景返还正确（印 2 返 3）",
          s2["order"]["settlement"]["released"] == {"Q4-B1": 3},
          str(s2["order"]["settlement"]))
    check("最终全局守恒", svc2.conservation()["ok"])


# -- Q5 ---------------------------------------------------------------------

def test_early_stop_machine_outage_locking_and_resume(base):
    section("Q5 提前停印/印机失联：未确认停止前份额锁定；无关份额可用；恢复续办")
    anchors, creds = issue_credentials(
        os.path.join(base, "q5"),
        [("Q5-B1", b"q5-cover-1"), ("Q5-B2", b"q5-cover-2")], seed=51)
    spec = spec_3factories([
        ("Q5-B1", b"q5-cover-1", 100, {"F1": 60, "F2": 40, "F3": 0}),
        ("Q5-B2", b"q5-cover-2", 40, {"F1": 10, "F2": 30, "F3": 0}),
    ], machines=[{"id": "M1", "factory": "F1"},
                 {"id": "M1B", "factory": "F1"},
                 {"id": "M2", "factory": "F2"},
                 {"id": "M3", "factory": "F3"}])
    svc, _qdir = new_service(base, "q5", spec, anchors, seed=52)
    provision(svc, creds, fids=["F1", "F2"])

    oid = "F1-PO-Q5-1"
    svc.create_order("F1", oid, {"Q5-B1": 20}, "M1")
    svc.print_batch("F1", oid, "Q5-B1", {"Q5-B1": 7})

    # Machine M1 becomes unreachable (simulated outage / link black-hole).
    svc.net.isolate("machine-M1")
    s = svc.settle_order("F1", oid)
    check("印机失联时结算返回 WAIT", s["status"] == WAIT, str(s)[:160])
    b = book_bucket(svc, "F1", "Q5-B1")
    check("WAIT 期间 20 册继续占用、未印部分不返还",
          b["available"] == 40 and b["order_reserved"] == 20
          and b["printed_confirmed"] == 0, str(b))
    s_retry = svc.settle_order("F1", oid)
    check("反复结算 WAIT 不改变台账",
          s_retry["status"] == WAIT
          and book_bucket(svc, "F1", "Q5-B1")["order_reserved"] == 20)
    big = svc.create_order("F1", "F1-PO-Q5-BIG", {"Q5-B1": 41}, "M1")
    check("可能仍被印出的锁定份额不能拿去开新单（41>可用40）",
          not big.get("ok") and big.get("code") == "INSUFFICIENT_QUOTA")

    # Unrelated available share (Q5-B2 on a DIFFERENT machine) works normally.
    oid2 = "F1-PO-Q5-2"
    c2 = svc.create_order("F1", oid2, {"Q5-B2": 4}, "M1B")
    check("无关书号份额在另一印机上照常开单", c2.get("ok"), str(c2))
    pb = svc.print_batch("F1", oid2, "Q5-B2", {"Q5-B2": 4}, machine_id="M1B")
    check("无关印单在 M1 失联期间仍可实际分批印制", pb.get("ok"), str(pb)[:160])
    s2 = svc.settle_order("F1", oid2)
    check("无关印单正常结算（印4返0）",
          s2["status"] == SETTLED
          and s2["order"]["settlement"]["printed"] == {"Q5-B2": 4}, str(s2)[:160])

    # Communication restored: resume settlement with the original order id.
    svc.net.heal()
    s3 = svc.settle_order("F1", oid)
    check("恢复后凭原单号结算成功", s3["status"] == SETTLED, str(s3)[:200])
    check("印机实印 7、返还 13",
          s3["order"]["settlement"]["printed"] == {"Q5-B1": 7}
          and s3["order"]["settlement"]["released"] == {"Q5-B1": 13})
    b2 = book_bucket(svc, "F1", "Q5-B1")
    check("结算后 available=53、reserved=0、printed=7",
          b2["available"] == 53 and b2["order_reserved"] == 0
          and b2["printed_confirmed"] == 7, str(b2))

    # After stop confirmation, a late/reordered batch must not complete.
    late = svc.print_batch("F1", oid, "Q5-LATE", {"Q5-B1": 1})
    check("停印后新批次被拒 ORDER_STOPPED",
          not late.get("ok") and late.get("code") == "ORDER_STOPPED", str(late))

    # STOP reply lost after the machine durably stopped: retry converges.
    oid3 = "F1-PO-Q5-3"
    svc.create_order("F1", oid3, {"Q5-B1": 5}, "M1")
    svc.print_batch("F1", oid3, "Q5-3A", {"Q5-B1": 2})
    armed = {"done": False}

    def swallow_stop(resp):
        if (resp.get("order_id") == oid3 and resp.get("stopped") is True
                and not armed["done"]):
            armed["done"] = True
            return False
        return True

    svc.net.intercept_replies("machine-M1", "factory-F1", swallow_stop)
    s4 = svc.settle_order("F1", oid3)
    svc.net.clear_interceptors()
    check("停止回包丢失时首次结算 WAIT（不凭超时返还）",
          s4["status"] == WAIT and armed["done"], str(s4)[:160])
    s5 = svc.settle_order("F1", oid3)
    check("重试停止确认+结算成功（印2返3）",
          s5["status"] == SETTLED
          and s5["order"]["settlement"]["printed"] == {"Q5-B1": 2}
          and s5["order"]["settlement"]["released"] == {"Q5-B1": 3}, str(s5)[:200])
    check("全部结算后全局守恒", svc.conservation()["ok"])


# -- Q6 ---------------------------------------------------------------------

def test_transfer_whole_sheet_atomic_and_usable_after_receipt(base):
    section("Q6 跨厂移交：整张单原子；发出即锁；接收整单入账后才可用")
    anchors, creds = issue_credentials(
        os.path.join(base, "q6"),
        [("Q6-B1", b"q6-cover-1"), ("Q6-B2", b"q6-cover-2")], seed=61)
    spec = spec_3factories([
        ("Q6-B1", b"q6-cover-1", 100, {"F1": 50, "F2": 30, "F3": 20}),
        ("Q6-B2", b"q6-cover-2", 60, {"F1": 20, "F2": 25, "F3": 15}),
    ])
    svc, _qdir = new_service(base, "q6", spec, anchors, seed=62)
    provision(svc, creds)

    tid = "F1-X-Q6-1"
    c = svc.create_transfer("F1", tid, {"Q6-B1": 12, "Q6-B2": 8}, "F2")
    check("移交单创建并送达接收厂", c.get("ok") and c.get("offer_acked"), str(c)[:200])
    f1b1 = book_bucket(svc, "F1", "Q6-B1")
    f1b2 = book_bucket(svc, "F1", "Q6-B2")
    check("发出厂锁定：B1 avail38/transit12",
          f1b1["available"] == 38 and f1b1["transfer_out_pending"] == 12, str(f1b1))
    check("发出厂锁定：B2 avail12/transit8",
          f1b2["available"] == 12 and f1b2["transfer_out_pending"] == 8, str(f1b2))
    tv1 = svc.query_transfer("F1", tid)["transfer"]
    check("发出厂视角 WAIT/INIT", tv1["status"] == WAIT and tv1["local_state"] == "INIT")

    f2b1 = book_bucket(svc, "F2", "Q6-B1")
    f2b2 = book_bucket(svc, "F2", "Q6-B2")
    check("接收厂入账前可用份额不变（B1=30,B2=25）",
          f2b1["available"] == 30 and f2b2["available"] == 25)
    check("接收厂查询到移交中待确认 B1=12/B2=8",
          f2b1["transfer_in_pending"] == 12 and f2b2["transfer_in_pending"] == 8)
    tv2 = svc.query_transfer("F2", tid)["transfer"]
    check("接收厂视角 WAIT/OFFERED", tv2["status"] == WAIT and tv2["local_state"] == "OFFERED")
    check("移交进行中全局守恒", svc.conservation()["ok"])

    a = svc.accept_transfer("F2", tid)
    check("接收厂取得整单 RECEIVED", a["status"] == RECEIVED, str(a)[:200])
    f2b1p = book_bucket(svc, "F2", "Q6-B1")
    f2b2p = book_bucket(svc, "F2", "Q6-B2")
    check("整单两行原子入账：B1 30→42、B2 25→33",
          f2b1p["available"] == 42 and f2b2p["available"] == 33,
          f"{f2b1p['available']}/{f2b2p['available']}")
    check("接收后待确认清零",
          f2b1p["transfer_in_pending"] == 0 and f2b2p["transfer_in_pending"] == 0)
    f1b1p = book_bucket(svc, "F1", "Q6-B1")
    check("发出厂移交份额永久出清（transit=0，不退回）",
          f1b1p["transfer_out_pending"] == 0 and f1b1p["available"] == 38)
    check("两厂按单查到确定结局 RECEIVED",
          svc.query_transfer("F1", tid)["transfer"]["status"] == RECEIVED
          and svc.query_transfer("F2", tid)["transfer"]["status"] == RECEIVED)
    check("移交完成后全局守恒", svc.conservation()["ok"])

    # The received whole sheet is immediately usable for a print order.
    po = "F2-PO-Q6"
    r = svc.create_order("F2", po, {"Q6-B1": 12, "Q6-B2": 8}, "M2")
    check("接收额度可直接开印单（恰好整单数量）", r.get("ok"), str(r))
    svc.print_batch("F2", po, "F2-M2-Q6-B1", {"Q6-B1": 12})
    svc.print_batch("F2", po, "F2-M2-Q6-B2", {"Q6-B2": 8})
    st = svc.settle_order("F2", po)
    check("用移交来的额度印制并结算成功",
          st["status"] == SETTLED
          and st["order"]["settlement"]["printed"] == {"Q6-B1": 12, "Q6-B2": 8})
    check("端到端后全局守恒", svc.conservation()["ok"])

    # Idempotency / content identity for transfers.
    avail_before_dup = book_bucket(svc, "F2", "Q6-B1")["available"]
    a2 = svc.accept_transfer("F2", tid)
    check("重复接收不二次入账", a2["status"] == RECEIVED
          and book_bucket(svc, "F2", "Q6-B1")["available"] == avail_before_dup)
    c_retry = svc.create_transfer("F1", tid, {"Q6-B2": 8, "Q6-B1": 12}, "F2")
    check("同移交号同内容重试 replayed 且重新送达 offer",
          c_retry.get("ok") and c_retry.get("replayed") is True
          and c_retry.get("offer_acked") is True, str(c_retry)[:160])
    # The re-sent OFFER is a duplicate at F2 and must not change anything.
    check("重复 offer 不改变接收厂余额",
          book_bucket(svc, "F2", "Q6-B1")["available"] == avail_before_dup)
    c_bad = svc.create_transfer("F1", tid, {"Q6-B1": 13, "Q6-B2": 8}, "F2")
    check("同移交号改内容被拒 CONTENT_MISMATCH",
          not c_bad.get("ok") and c_bad.get("code") == "CONTENT_MISMATCH")
    c_sameid_otherpeer = svc.create_transfer("F1", tid, {"Q6-B1": 12, "Q6-B2": 8}, "F3")
    check("同号改接收厂被拒", not c_sameid_otherpeer.get("ok")
          and c_sameid_otherpeer.get("code") == "CONTENT_MISMATCH")


# -- Q7 ---------------------------------------------------------------------

def test_transfer_cancel_returns_whole_sheet(base):
    section("Q7 移交取消：整单退回发出厂；通知收敛；重复取消幂等")
    anchors, _creds = issue_credentials(
        os.path.join(base, "q7"), [("Q7-B1", b"q7-cover")], seed=71)
    spec = spec_3factories([
        ("Q7-B1", b"q7-cover", 100, {"F1": 50, "F2": 30, "F3": 20})])
    svc, _qdir = new_service(base, "q7", spec, anchors, seed=72)

    tid = "F1-X-Q7"
    svc.create_transfer("F1", tid, {"Q7-B1": 10}, "F2")
    check("移交中 F1 锁定 10",
          book_bucket(svc, "F1", "Q7-B1")["transfer_out_pending"] == 10
          and book_bucket(svc, "F1", "Q7-B1")["available"] == 40)

    c = svc.cancel_transfer("F1", tid)
    check("取消在发出厂作出 ABORTED 决定", c.get("ok") and c.get("outcome") == "ABORTED",
          str(c)[:160])
    f1 = book_bucket(svc, "F1", "Q7-B1")
    check("整单退回：F1 available 恢复 50、transit 清零",
          f1["available"] == 50 and f1["transfer_out_pending"] == 0, str(f1))
    check("发出厂按单查到 RETURNED",
          svc.query_transfer("F1", tid)["transfer"]["status"] == RETURNED)
    # cancel_transfer best-effort pushes the decision; link is up here.
    f2t = svc.query_transfer("F2", tid)["transfer"]
    check("接收厂经决策通知收敛为 RETURNED 且未入账",
          f2t["status"] == RETURNED and f2t["local_state"] == "ABORTED", str(f2t))
    check("F2 可用始终为 30、待确认清零",
          book_bucket(svc, "F2", "Q7-B1")["available"] == 30
          and book_bucket(svc, "F2", "Q7-B1")["transfer_in_pending"] == 0)
    check("取消后全局守恒", svc.conservation()["ok"])

    c2 = svc.cancel_transfer("F1", tid)
    check("重复取消幂等返回 ABORTED",
          c2.get("ok") and c2.get("outcome") == "ABORTED"
          and book_bucket(svc, "F1", "Q7-B1")["available"] == 50)
    a = svc.accept_transfer("F2", tid)
    check("取消后接收方再接收得到 RETURNED", a["status"] == RETURNED)
    raw = svc.net.rpc("factory-F2", "factory-F1",
                      {"kind": "XFER_ACCEPT", "transfer_id": tid})
    check("迟到的 XFER_ACCEPT 被发出厂以 CANCELLED 拒绝",
          raw is not None and not raw.get("ok")
          and raw.get("code") == "CANCELLED" and raw.get("outcome") == "ABORTED")
    rec = svc.reconcile_transfer("F2", tid)
    check("reconcile 保持 RETURNED", rec["transfer"]["status"] == RETURNED)


# -- Q8 ---------------------------------------------------------------------

def _race_env(base, name, seed):
    anchors, _ = issue_credentials(os.path.join(base, name),
                                   [("R-B1", b"race-cover")], seed=seed)
    spec = spec_3factories([
        ("R-B1", b"race-cover", 100, {"F1": 50, "F2": 30, "F3": 20})])
    return new_service(base, name, spec, anchors, seed=seed + 1)[0]


def _queue_race(svc, tid, content_hash, order):
    """Queue cancel (F1 self) and accept (F2->F1) in `order`; drain."""
    resps = {}
    cancel_req = {"kind": "TRANSFER_CANCEL", "transfer_id": tid}
    accept_req = {"kind": "XFER_ACCEPT", "transfer_id": tid,
                  "content_hash": content_hash}
    specs = {
        "cancel": ("factory-F1", "factory-F1", cancel_req),
        "accept": ("factory-F2", "factory-F1", accept_req),
    }
    for key in order:
        src, dst, req = specs[key]
        svc.send_raw(src, dst, req,
                     on_response=lambda r, k=key: resps.setdefault(k, r))
    svc.run_network()
    return resps


def test_cancel_accept_race_deterministic_and_loss_wait(base):
    section("Q8 取消×接收交错：唯一结局；回包丢失；分区 WAIT 绝不超时退回")

    # --- Q8a accept event durable-first -> receiver wins ---------------
    svc = _race_env(base, "q8a", 81)
    svc.net.min_delay = svc.net.max_delay = 0.0
    tid = "F1-X-RACE-A"
    svc.create_transfer("F1", tid, {"R-B1": 10}, "F2")
    h = svc.query_transfer("F1", tid)["transfer"]["content_hash"]
    resps = _queue_race(svc, tid, h, ["accept", "cancel"])
    check("交错A：先处理的 ACCEPT 决策 COMMITTED",
          resps["accept"].get("outcome") == "COMMITTED")
    check("交错A：后到的 CANCEL 得到 COMMITTED 终局回放",
          resps["cancel"].get("outcome") == "COMMITTED")
    svc.reconcile_transfer("F2", tid)
    f1 = book_bucket(svc, "F1", "R-B1")
    f2 = book_bucket(svc, "F2", "R-B1")
    check("交错A 结局=接收厂获得：F1 出清 10（avail40/transit0）",
          f1["available"] == 40 and f1["transfer_out_pending"] == 0, str(f1))
    check("交错A：F2 入账 +10（30→40）且仅一次", f2["available"] == 40, str(f2))
    check("交错A：两厂查询均 RECEIVED",
          svc.query_transfer("F1", tid)["transfer"]["status"] == RECEIVED
          and svc.query_transfer("F2", tid)["transfer"]["status"] == RECEIVED)
    check("交错A：守恒", svc.conservation()["ok"])

    # --- Q8b cancel durable-first -> sender wins ------------------------
    svc = _race_env(base, "q8b", 82)
    svc.net.min_delay = svc.net.max_delay = 0.0
    tid = "F1-X-RACE-B"
    svc.create_transfer("F1", tid, {"R-B1": 7}, "F2")
    h = svc.query_transfer("F1", tid)["transfer"]["content_hash"]
    resps = _queue_race(svc, tid, h, ["cancel", "accept"])
    check("交错B：先处理的 CANCEL 决策 ABORTED",
          resps["cancel"].get("outcome") == "ABORTED")
    check("交错B：后到的 ACCEPT 被 CANCELLED 拒绝",
          resps["accept"].get("ok") is False
          and resps["accept"].get("code") == "CANCELLED"
          and resps["accept"].get("outcome") == "ABORTED")
    svc.reconcile_transfer("F2", tid)
    f1 = book_bucket(svc, "F1", "R-B1")
    f2 = book_bucket(svc, "F2", "R-B1")
    check("交错B 结局=退回发出厂：F1 恢复 50/transit0",
          f1["available"] == 50 and f1["transfer_out_pending"] == 0, str(f1))
    check("交错B：F2 未入账（仍 30）", f2["available"] == 30)
    check("交错B：两厂查询均 RETURNED",
          svc.query_transfer("F1", tid)["transfer"]["status"] == RETURNED
          and svc.query_transfer("F2", tid)["transfer"]["status"] == RETURNED)
    check("交错B：守恒", svc.conservation()["ok"])

    # --- Q8c accept reply lost after sender committed -> WAIT then retry
    svc = _race_env(base, "q8c", 83)
    tid = "F1-X-RACE-C"
    svc.create_transfer("F1", tid, {"R-B1": 6}, "F2")
    armed = {"done": False}

    def swallow_accept_reply(resp):
        if resp.get("outcome") == "COMMITTED" and not armed["done"]:
            armed["done"] = True
            return False
        return True

    svc.net.intercept_replies("factory-F1", "factory-F2", swallow_accept_reply)
    a = svc.accept_transfer("F2", tid)
    check("接收回包丢失：调用方得到 WAIT/UNREACHABLE 且不记账",
          a["status"] == WAIT and a.get("code") == "UNREACHABLE", str(a)[:200])
    check("丢失窗口内 F2 可用不变（30）、记录仍 OFFERED",
          book_bucket(svc, "F2", "R-B1")["available"] == 30
          and svc.query_transfer("F2", tid)["transfer"]["local_state"] == "OFFERED")
    check("发送方事实上已 COMMITTED（决策不依赖回包）",
          svc.query_transfer("F1", tid)["transfer"]["status"] == RECEIVED)
    svc.net.clear_interceptors()
    a2 = svc.accept_transfer("F2", tid)
    check("同号重试接收：回放 COMMITTED 并整单入账",
          a2["status"] == RECEIVED
          and book_bucket(svc, "F2", "R-B1")["available"] == 36, str(a2)[:160])
    check("回包丢失恢复后守恒", svc.conservation()["ok"])

    # --- Q8d partition: accept undetermined -> WAIT; no timeout rollback
    svc = _race_env(base, "q8d", 84)
    tid = "F3-X-RACE-D"
    svc.create_transfer("F3", tid, {"R-B1": 5}, "F2")
    svc.net.partition(["factory-F2"], ["factory-F3"])
    r = svc.reconcile_transfer("F2", tid)
    check("分区中 reconcile 接收侧得到 WAIT",
          r["transfer"]["status"] == WAIT and r["transfer"]["local_state"] == "OFFERED")
    a = svc.accept_transfer("F2", tid)
    check("分区中接收请求返回 WAIT/UNREACHABLE",
          a["status"] == WAIT and a.get("code") == "UNREACHABLE")
    f3 = book_bucket(svc, "F3", "R-B1")
    check("WAIT 期间 F3 份额仍锁定（avail15/transit5），未凭超时退回",
          f3["available"] == 15 and f3["transfer_out_pending"] == 5, str(f3))
    check("WAIT 期间 F2 未入账（30）",
          book_bucket(svc, "F2", "R-B1")["available"] == 30)
    # Sender cancel is a local decision and proceeds even while F2 is cut.
    c = svc.cancel_transfer("F3", tid)
    check("发出厂在分区内仍可作出取消决定 ABORTED", c.get("outcome") == "ABORTED")
    svc.net.heal()
    r2 = svc.reconcile_transfer("F2", tid)
    check("恢复通信后凭原单收敛为 RETURNED",
          r2["transfer"]["status"] == RETURNED)
    check("取消结局余额正确：F3=20、F2=30",
          book_bucket(svc, "F3", "R-B1")["available"] == 20
          and book_bucket(svc, "F2", "R-B1")["available"] == 30)
    check("分区 WAIT 场景守恒", svc.conservation()["ok"])

    # --- Q8e partition WAIT then ACCEPT after heal ---------------------
    svc = _race_env(base, "q8e", 85)
    tid = "F3-X-RACE-E"
    svc.create_transfer("F3", tid, {"R-B1": 4}, "F2")
    svc.net.partition(["factory-F2"], ["factory-F3"])
    check("分区接收 WAIT", svc.accept_transfer("F2", tid)["status"] == WAIT)
    svc.net.heal()
    a = svc.accept_transfer("F2", tid)
    check("恢复后接收成功 RECEIVED", a["status"] == RECEIVED)
    check("接收结局余额正确：F3 transit 清零 avail16；F2 34",
          book_bucket(svc, "F3", "R-B1")["available"] == 16
          and book_bucket(svc, "F3", "R-B1")["transfer_out_pending"] == 0
          and book_bucket(svc, "F2", "R-B1")["available"] == 34)
    check("守恒", svc.conservation()["ok"])


def test_randomized_race_many_seeds_with_restart(base):
    section("Q8b 随机多种子取消/接收交错（随机延迟/顺序/重启），结局唯一且守恒")
    rng = random.Random(20261204)
    outcomes = {"RECEIVED": 0, "RETURNED": 0}
    for seed in range(14):
        name = f"q8r-{seed:02d}"
        svc = _race_env(base, name, 900 + seed)
        svc.net.min_delay = 0.05
        svc.net.max_delay = 1.0
        tid = f"F1-X-RND-{seed}"
        amount = rng.randint(1, 12)
        svc.create_transfer("F1", tid, {"R-B1": amount}, "F2")
        h = svc.query_transfer("F1", tid)["transfer"]["content_hash"]
        order = rng.choice([["accept", "cancel"], ["cancel", "accept"]])
        resps = _queue_race(svc, tid, h, order)

        # Sometimes restart both ledgers/machines before reconciliation.
        if seed % 3 == 0:
            qdir = os.path.join(base, name, "quota")
            svc = reopen_environment(qdir, {}, seed=5000 + seed)

        svc.net.heal()
        rv = svc.reconcile_transfer("F2", tid)
        svc.reconcile_transfer("F1", tid)
        status = rv["transfer"]["status"]
        outcomes[status] += 1
        f1 = book_bucket(svc, "F1", "R-B1")
        f2 = book_bucket(svc, "F2", "R-B1")
        cons = svc.conservation()
        if status == RECEIVED:
            ok = (f1["available"] == 50 - amount
                  and f1["transfer_out_pending"] == 0
                  and f2["available"] == 30 + amount)
        else:
            ok = (status == RETURNED and f1["available"] == 50
                  and f1["transfer_out_pending"] == 0
                  and f2["available"] == 30)
        check(f"种子 {seed:02d} 交错顺序={order[0]}先 结局={status} 余额正确 守恒={cons['ok']}",
              status in (RECEIVED, RETURNED) and ok and cons["ok"],
              f"f1={f1} f2={f2} cons={cons.get('ok')}")
    print(f"    随机竞态结局统计: {outcomes}（两种结局都必须出现过）")
    check("两种竞态结局均在随机种子中出现",
          outcomes["RECEIVED"] > 0 and outcomes["RETURNED"] > 0, str(outcomes))


# -- Q9 ---------------------------------------------------------------------

def test_restart_and_partition_recovery_transfer_original_id(base):
    section("Q9 重启+断链后凭原移交单续办，只需两厂在线")
    anchors, _ = issue_credentials(os.path.join(base, "q9"),
                                   [("Q9-B1", b"q9-1"), ("Q9-B2", b"q9-2")], seed=91)
    spec = spec_3factories([
        ("Q9-B1", b"q9-1", 100, {"F1": 50, "F2": 30, "F3": 20}),
        ("Q9-B2", b"q9-2", 60, {"F1": 20, "F2": 25, "F3": 15})])
    svc, qdir = new_service(base, "q9", spec, anchors, seed=92)
    tid = "F1-X-Q9-1"
    svc.create_transfer("F1", tid, {"Q9-B1": 8, "Q9-B2": 3}, "F2")

    # Full independent restart of every ledger and machine.
    svc2 = reopen_environment(qdir, anchors, seed=93)
    check("重启后移交记录仍在（F1 INIT）",
          svc2.query_transfer("F1", tid)["transfer"]["local_state"] == "INIT")
    check("重启后接收侧记录仍在（F2 OFFERED）",
          svc2.query_transfer("F2", tid)["transfer"]["local_state"] == "OFFERED")
    check("重启后锁定份额延续",
          book_bucket(svc2, "F1", "Q9-B1")["transfer_out_pending"] == 8
          and book_bucket(svc2, "F1", "Q9-B2")["transfer_out_pending"] == 3)

    # Partition the two factories: reconciliation must show WAIT, not decide.
    svc2.net.partition(["factory-F1"], ["factory-F2"])
    r2 = svc2.reconcile_transfer("F2", tid)
    r1 = svc2.reconcile_transfer("F1", tid)
    check("断链时两侧 reconcile 均为 WAIT",
          r2["transfer"]["status"] == WAIT and r1["transfer"]["status"] == WAIT)
    check("断链期间无份额变动", svc2.conservation()["ok"])
    check("配额网络中没有见证节点（移交续办不依赖发号集群）",
          not any(n.startswith("w") for n in svc2.net.handlers))

    # Heal; cancel path resumes with the ORIGINAL id.
    svc2.net.heal()
    c = svc2.cancel_transfer("F1", tid)
    check("重启恢复后凭原单号取消成功", c.get("outcome") == "ABORTED", str(c)[:160])
    rv = svc2.reconcile_transfer("F2", tid)
    check("F2 凭原单号收敛为 RETURNED", rv["transfer"]["status"] == RETURNED)
    check("取消路径余额复原且守恒",
          book_bucket(svc2, "F1", "Q9-B1")["available"] == 50
          and book_bucket(svc2, "F2", "Q9-B1")["available"] == 30
          and svc2.conservation()["ok"])

    # Second transfer: restart again, then accept to completion.
    tid2 = "F1-X-Q9-2"
    svc2.create_transfer("F1", tid2, {"Q9-B1": 5}, "F2")
    svc3 = reopen_environment(qdir, anchors, seed=94)
    a = svc3.accept_transfer("F2", tid2)
    check("再次重启后凭原单号接收成功 RECEIVED", a["status"] == RECEIVED, str(a)[:160])
    check("接收路径余额正确（F1 45/transit0，F2 35）",
          book_bucket(svc3, "F1", "Q9-B1")["available"] == 45
          and book_bucket(svc3, "F1", "Q9-B1")["transfer_out_pending"] == 0
          and book_bucket(svc3, "F2", "Q9-B1")["available"] == 35)
    check("最终守恒", svc3.conservation()["ok"])


# -- Q10 --------------------------------------------------------------------

def test_chain_transfer_and_reprint_to_third_factory(base):
    section("Q10 已取得额度继续印制 + 再移交第三厂（链式），精确守恒")
    anchors, creds = issue_credentials(
        os.path.join(base, "q10"),
        [("Q10-B1", b"q10-1"), ("Q10-B2", b"q10-2")], seed=101)
    spec = spec_3factories([
        ("Q10-B1", b"q10-1", 100, {"F1": 50, "F2": 30, "F3": 20}),
        ("Q10-B2", b"q10-2", 60, {"F1": 20, "F2": 25, "F3": 15})])
    svc, _qdir = new_service(base, "q10", spec, anchors, seed=102)
    provision(svc, creds)

    # F1 -> F2: B1 10.
    svc.create_transfer("F1", "F1-X-Q10-A", {"Q10-B1": 10}, "F2")
    check("F1→F2 移交接收",
          svc.accept_transfer("F2", "F1-X-Q10-A")["status"] == RECEIVED)

    # F2 -> F3 as ONE sheet mixing received B1 (4) and own B2 (6).
    tid = "F2-X-Q10-B"
    c = svc.create_transfer("F2", tid, {"Q10-B1": 4, "Q10-B2": 6}, "F3")
    check("F2 用已取得+自有份额组整张单再移交 F3", c.get("ok"), str(c)[:160])
    check("F2 锁定正确（B1 avail36/transit4；B2 avail19/transit6）",
          book_bucket(svc, "F2", "Q10-B1")["available"] == 36
          and book_bucket(svc, "F2", "Q10-B1")["transfer_out_pending"] == 4
          and book_bucket(svc, "F2", "Q10-B2")["available"] == 19
          and book_bucket(svc, "F2", "Q10-B2")["transfer_out_pending"] == 6)
    a = svc.accept_transfer("F3", tid)
    check("F3 整单取得（含再移交额度）", a["status"] == RECEIVED)
    check("F3 入账 B1 20+4=24、B2 15+6=21",
          book_bucket(svc, "F3", "Q10-B1")["available"] == 24
          and book_bucket(svc, "F3", "Q10-B2")["available"] == 21)

    # Each factory prints its remaining/owned quota to completion.
    # F1 prints all its remaining B1 available (40) and B2 (20).
    svc.create_order("F1", "F1-PO-Q10", {"Q10-B1": 40, "Q10-B2": 20}, "M1")
    svc.print_batch("F1", "F1-PO-Q10", "F1-Q10-B1a", {"Q10-B1": 20})
    svc.print_batch("F1", "F1-PO-Q10", "F1-Q10-B1b", {"Q10-B1": 20})
    svc.print_batch("F1", "F1-PO-Q10", "F1-Q10-B2", {"Q10-B2": 20})
    check("F1 结算", svc.settle_order("F1", "F1-PO-Q10")["status"] == SETTLED)

    # F2 prints 10 of its B1 (from the received 10).
    svc.create_order("F2", "F2-PO-Q10", {"Q10-B1": 10}, "M2")
    svc.print_batch("F2", "F2-PO-Q10", "F2-Q10-B1", {"Q10-B1": 10})
    check("F2 结算", svc.settle_order("F2", "F2-PO-Q10")["status"] == SETTLED)

    # F3 prints exactly the transferred sheet {B1:4, B2:6}.
    svc.create_order("F3", "F3-PO-Q10", {"Q10-B1": 4, "Q10-B2": 6}, "M3")
    svc.print_batch("F3", "F3-PO-Q10", "F3-Q10-B1", {"Q10-B1": 4})
    svc.print_batch("F3", "F3-PO-Q10", "F3-Q10-B2", {"Q10-B2": 6})
    check("F3 用再移交额度结算",
          svc.settle_order("F3", "F3-PO-Q10")["status"] == SETTLED)

    # Exact final ledger for B1 (cap 100):
    #  F1: printed 40, avail 0  (its original 50 lost 10 to F2)
    #  F2: printed 10, avail 26 (30 own +10 in -4 out -10 printed)
    #  F3: printed 4,  avail 20 (20 own; +4 in then printed)
    f1 = book_bucket(svc, "F1", "Q10-B1")
    f2 = book_bucket(svc, "F2", "Q10-B1")
    f3 = book_bucket(svc, "F3", "Q10-B1")
    check("B1 精确终态 F1 (avail0/res0/printed40)",
          (f1["available"], f1["order_reserved"], f1["printed_confirmed"])
          == (0, 0, 40), str(f1))
    check("B1 精确终态 F2 (avail26/res0/printed10)",
          (f2["available"], f2["order_reserved"], f2["printed_confirmed"])
          == (26, 0, 10), str(f2))
    check("B1 精确终态 F3 (avail20/res0/printed4)",
          (f3["available"], f3["order_reserved"], f3["printed_confirmed"])
          == (20, 0, 4), str(f3))
    total_b1 = sum(b["available"] + b["order_reserved"] + b["printed_confirmed"]
                   + b["transfer_out_pending"]
                   for b in (f1, f2, f3))
    check("B1 四桶合计精确=上限 100（无重复使用）", total_b1 == 100, str(total_b1))

    # B2 (cap 60): F1 printed20 avail0; F2 avail19; F3 avail15 printed6.
    g1 = book_bucket(svc, "F1", "Q10-B2")
    g2 = book_bucket(svc, "F2", "Q10-B2")
    g3 = book_bucket(svc, "F3", "Q10-B2")
    check("B2 精确终态",
          (g1["available"], g1["printed_confirmed"]) == (0, 20)
          and (g2["available"], g2["printed_confirmed"]) == (19, 0)
          and (g3["available"], g3["printed_confirmed"]) == (15, 6),
          f"{g1} {g2} {g3}")
    total_b2 = sum(b["available"] + b["order_reserved"] + b["printed_confirmed"]
                   + b["transfer_out_pending"]
                   for b in (g1, g2, g3))
    check("B2 四桶合计精确=上限 60", total_b2 == 60, str(total_b2))
    check("全局守恒接口 ok", svc.conservation()["ok"])


# -- Q11 --------------------------------------------------------------------

def test_late_and_duplicate_requests_converge(base):
    section("Q11 迟到/重复请求：任意重放与乱序都不重复占用")
    anchors, creds = issue_credentials(os.path.join(base, "q11"),
                                       [("Q11-B1", b"q11")], seed=111)
    spec = spec_3factories([
        ("Q11-B1", b"q11", 100, {"F1": 50, "F2": 30, "F3": 20})])
    svc, _qdir = new_service(base, "q11", spec, anchors, seed=112)
    provision(svc, creds)
    tid = "F1-X-Q11"
    svc.create_transfer("F1", tid, {"Q11-B1": 9}, "F2")
    svc.accept_transfer("F2", tid)
    check("基线移交 RECEIVED",
          svc.query_transfer("F2", tid)["transfer"]["status"] == RECEIVED)

    # Duplicate offer arriving late at the receiver.
    off = svc.net.rpc("factory-F1", "factory-F2", {
        "kind": "XFER_OFFER", "transfer_id": tid, "sender": "F1",
        "receiver": "F2", "items": {"Q11-B1": 9}})
    check("迟到重复 OFFER 幂等回放", off.get("ok") and off.get("replayed") is True)
    # Duplicate accept arriving late at the sender.
    acc = svc.net.rpc("factory-F2", "factory-F1",
                      {"kind": "XFER_ACCEPT", "transfer_id": tid})
    check("迟到重复 ACCEPT 回放 COMMITTED",
          acc.get("ok") and acc.get("outcome") == "COMMITTED"
          and acc.get("replayed") is True)
    # Duplicate decision push to receiver.
    dec = svc.net.rpc("factory-F1", "factory-F2", {
        "kind": "XFER_DECISION", "transfer_id": tid, "sender": "F1",
        "outcome": "COMMITTED", "items": {"Q11-B1": 9}})
    check("迟到 DECISION 幂等", dec.get("ok") and dec.get("replayed") is True)
    # Duplicate local commit apply.
    ap = svc._factory_call("F2", {"kind": "TRANSFER_APPLY_COMMIT",
                                  "transfer_id": tid,
                                  "items": {"Q11-B1": 9}})
    check("重复入账应用不重复加份额", ap.get("ok") and ap.get("replayed") is True)
    check("F2 仍只增加一次 9（30→39）",
          book_bucket(svc, "F2", "Q11-B1")["available"] == 39)
    check("F1 仍只扣一次（50→41）",
          book_bucket(svc, "F1", "Q11-B1")["available"] == 41)
    check("守恒", svc.conservation()["ok"])

    # A stale/late batch id reused with the SAME content is safe; with
    # different content rejected (already Q3, here via raw late delivery).
    oc = svc.create_order("F2", "F2-PO-Q11", {"Q11-B1": 3}, "M2")
    check("Q11 F2 印单创建（凭据已安装）", oc.get("ok"), str(oc)[:160])
    r1 = svc.print_batch("F2", "F2-PO-Q11", "Q11-BATCH", {"Q11-B1": 3})
    check("Q11 首批成功", r1.get("ok"), str(r1)[:160])
    r2 = svc.net.rpc("factory-F2", "machine-M2", {
        "kind": "MACHINE_PRINT_BATCH", "batch_id": "Q11-BATCH",
        "order_id": "F2-PO-Q11", "lines": {"Q11-B1": 3}})
    check("迟到重复批次请求回放原回执", r2.get("ok") and r2.get("replayed") is True
          and r2["receipt"]["seq"] == r1["receipt"]["seq"], str(r2)[:160])
    st = svc.machine_status("M2", "F2-PO-Q11", fid="F2")
    check("机器仅记录一个批次、累计 3",
          st.get("ok") and len(st["batches"]) == 1
          and st["printed"] == {"Q11-B1": 3}, str(st)[:160])


# -- Q12 randomized adversarial soak ----------------------------------------

def _split(total, rng, max_chunk=3):
    parts = []
    rem = total
    while rem > 0:
        c = rng.randint(1, min(max_chunk, rem))
        parts.append(c)
        rem -= c
    return parts


def soak_one(seed, root):
    rng = random.Random(seed)
    d = os.path.join(root, f"soak-{seed:02d}")
    anchors, creds = issue_credentials(
        d, [(f"SB1-{seed}", f"soak1-{seed}".encode()),
            (f"SB2-{seed}", f"soak2-{seed}".encode())], seed=seed * 3 + 1)
    b1, b2 = f"SB1-{seed}", f"SB2-{seed}"
    spec = spec_3factories([
        (b1, f"soak1-{seed}".encode(), 90, {"F1": 40, "F2": 30, "F3": 20}),
        (b2, f"soak2-{seed}".encode(), 60, {"F1": 25, "F2": 20, "F3": 15}),
    ])
    qdir = os.path.join(d, "quota")
    svc = setup_environment(qdir, spec, anchors, seed=seed * 13 + 5)
    provision(svc, creds)

    eps = ["factory-F1", "factory-F2", "factory-F3",
           "machine-M1", "machine-M2", "machine-M3"]
    for a in eps:
        for b in eps:
            if a != b and rng.random() < 0.5:
                svc.net.set_loss(a, b, rng.choice([0.05, 0.1, 0.15]))

    oid_n = tid_n = bid_n = 0
    orders = []
    transfers = []

    def call_retry(fn, tries=8, **kw):
        last = None
        for _ in range(tries):
            last = fn(**kw)
            if isinstance(last, dict) and last.get("ok"):
                return last
        return last

    for round_i in range(6):
        fid = f"F{rng.randint(1, 3)}"
        mid = f"M{fid[-1]}"
        fview = svc.query_factory(fid)["factory"]["books"]
        # Create one order this round if any line fits.
        items = {}
        for book, qty_max in ((b1, 4), (b2, 3)):
            avail = fview[book]["available"]
            if avail >= 1 and rng.random() < 0.8:
                items[book] = rng.randint(1, min(qty_max, avail))
        if items:
            oid_n += 1
            oid = f"{fid}-PO-S{seed}-{oid_n:03d}"
            cr = call_retry(svc.create_order, fid=fid, order_id=oid,
                            items=items, machine_id=mid)
            assert cr and cr.get("ok"), f"soak seed {seed} order create {cr}"
            orders.append((fid, oid, items, mid))
            for book, copies in items.items():
                for chunk in _split(copies, rng):
                    bid_n += 1
                    bid = f"{fid}-B-S{seed}-{bid_n:05d}"
                    # Occasional machine outage probe: one attempt while the
                    # machine endpoint is black-holed, then restore and retry.
                    if rng.random() < 0.15:
                        svc.net.isolate(f"machine-{mid}")
                        probe = svc.print_batch(fid, oid, bid, {book: chunk},
                                                machine_id=mid)
                        assert not probe.get("ok"), f"soak isolation probe {probe}"
                        svc.net.heal()
                    rb = None
                    for _try in range(10):
                        rb = svc.print_batch(fid, oid, bid, {book: chunk},
                                             machine_id=mid)
                        if rb.get("ok"):
                            break
                        if rb.get("code") in ("OVERPRINT", "CONTENT_MISMATCH",
                                              "ORDER_STOPPED"):
                            raise AssertionError(f"soak bad batch {rb}")
                    assert rb and rb.get("ok"), f"soak batch {bid} {rb}"
                    # Random same-id retry (must converge to the original receipt).
                    if rng.random() < 0.2:
                        rr = None
                        for _try in range(10):
                            rr = svc.print_batch(fid, oid, bid, {book: chunk},
                                                 machine_id=mid)
                            if rr.get("ok"):
                                break
                        assert rr and rr.get("ok") and rr.get("replayed"), rr

        # One transfer per round between distinct factories.
        if rng.random() < 0.9:
            s, r = rng.sample(["F1", "F2", "F3"], 2)
            tbook = rng.choice([b1, b2])
            savail = book_bucket(svc, s, tbook)["available"]
            amt = rng.randint(1, min(3, savail)) if savail >= 1 else 0
            if amt:
                tid_n += 1
                tid = f"{s}-X-S{seed}-{tid_n:03d}"
                tc = None
                for _ in range(8):
                    tc = svc.create_transfer(s, tid, {tbook: amt}, r)
                    if tc.get("ok") and tc.get("offer_acked"):
                        break
                assert tc and tc.get("ok"), f"soak transfer create {tc}"
                transfers.append((s, r, tid))
                if rng.random() < 0.5:
                    cc = None
                    for _ in range(8):
                        cc = svc.cancel_transfer(s, tid)
                        if cc.get("ok"):
                            break
                    assert cc and cc.get("ok"), f"soak cancel {cc}"
                else:
                    ac = None
                    for _ in range(8):
                        ac = svc.accept_transfer(r, tid)
                        if ac.get("status") in (RECEIVED, RETURNED):
                            break
                    assert ac and ac.get("status") in (RECEIVED, RETURNED), ac

        # Mid-run full restart once.
        if round_i == 2:
            qdir2 = qdir
            svc = reopen_environment(qdir2, anchors, seed=seed * 101 + round_i)
            for a in eps:
                for b in eps:
                    if a != b and rng.random() < 0.4:
                        svc.net.set_loss(a, b, rng.choice([0.05, 0.1]))

    # Convergence phase: clean links, settle every order, reconcile transfers.
    svc.net.heal()
    for fid, oid, items, mid in orders:
        last = None
        for _ in range(10):
            last = svc.settle_order(fid, oid)
            if last.get("status") == SETTLED:
                break
        assert last and last.get("status") == SETTLED, \
            f"soak seed {seed} order {oid} not settled: {last}"
        stl = last["order"]["settlement"]
        for book, copies in items.items():
            assert stl["printed"].get(book, 0) <= copies
            assert stl["released"].get(book, 0) == copies - stl["printed"][book]
        mst = svc.machine_status(mid, oid, fid=fid)
        assert mst.get("ok") and mst["stopped"] is True
        assert {b["batch_id"] for b in mst["batches"]} == \
               {b["batch_id"] for b in stl["batches"]}

    for fid in ("F1", "F2", "F3"):
        for _ in range(3):
            svc.reconcile_all(fid)
    for s, r, tid in transfers:
        vs = svc.query_transfer(s, tid)["transfer"]["status"]
        vr = svc.query_transfer(r, tid)["transfer"]["status"]
        assert vs in (RECEIVED, RETURNED) and vr == vs, \
            f"soak seed {seed} transfer {tid} unconverged {vs}/{vr}"

    cons = svc.conservation()
    assert cons["ok"], f"soak seed {seed} conservation broken: {cons.get('books')}"
    # Every stored receipt is re-fetchable from its machine.
    for fid, oid, items, mid in orders:
        q = svc.query_order(fid, oid)["order"]
        for rcpt in q["settlement"]["batches"]:
            got = svc.net.rpc(f"factory-{fid}", f"machine-{mid}",
                              {"kind": "MACHINE_RECEIPT",
                               "batch_id": rcpt["batch_id"]})
            assert got and got.get("ok"), f"soak receipt refetch {rcpt['batch_id']}"
    return len(orders), len(transfers)


def test_randomized_soak(base):
    section("Q12 随机对抗混合浸泡：丢包/隔离/重启/重试下全部收敛且守恒")
    total_orders = total_transfers = 0
    for seed in range(8):
        n_o, n_t = soak_one(seed, base)
        total_orders += n_o
        total_transfers += n_t
        check(f"浸泡种子 {seed:02d}：{n_o} 印单全部结算、{n_t} 移交全部终局、守恒",
              True)
    print(f"    浸泡合计：{total_orders} 印单、{total_transfers} 移交，"
          f"8 种子零重复额度")


# -- Q13 entry / persistence smoke -------------------------------------------

def test_service_entry_surface(base):
    section("Q13 可调用服务入口与持久化表面")
    anchors, creds = issue_credentials(
        os.path.join(base, "q13"), [("Q13-B1", b"q13")], seed=131)
    spec = spec_3factories([
        ("Q13-B1", b"q13", 10, {"F1": 10, "F2": 0, "F3": 0})],
        machines=[{"id": "M1", "factory": "F1"}])
    svc, qdir = new_service(base, "q13", spec, anchors, seed=132)
    check("PrintService 入口类可实例化且暴露核心方法",
          all(hasattr(svc, m) for m in (
              "create_order", "print_batch", "settle_order",
              "create_transfer", "cancel_transfer", "accept_transfer",
              "reconcile_transfer", "query_factory", "query_order",
              "query_transfer", "conservation", "install_credentials",
              "setup_environment" if False else "net")))
    provision(svc, creds, fids=["F1"])
    r = svc.create_order("F1", "Q13-PO", {"Q13-B1": 10}, "M1")
    check("入口调用开单成功", r.get("ok"))
    svc.print_batch("F1", "Q13-PO", "Q13-B", {"Q13-B1": 10})
    s = svc.settle_order("F1", "Q13-PO")
    check("入口调用结算成功", s["status"] == SETTLED)
    # Reopen via the public module function (the documented restart entry).
    svc2 = reopen_environment(qdir, anchors)
    check("reopen_environment 返回 PrintService 且状态延续",
          isinstance(svc2, PrintService)
          and svc2.query_order("F1", "Q13-PO")["order"]["state"] == SETTLED)
    check("config.json 可被外部读取为 JSON",
          json_loads_ok(os.path.join(qdir, "config.json")))


def json_loads_ok(path):
    import json
    try:
        with open(path, encoding="utf-8") as f:
            return isinstance(json.load(f), dict)
    except Exception:
        return False


# -- Q14 independent component restarts --------------------------------------

def test_independent_component_restarts(base):
    section("Q14 台账与印机分别独立重启（同网络替换处理器），事实与续办延续")
    from witness.machine import PrintMachine
    from witness.quota import QuotaLedger

    anchors, creds = issue_credentials(
        os.path.join(base, "q14"), [("Q14-B1", b"q14-cover")], seed=141)
    spec = spec_3factories([
        ("Q14-B1", b"q14-cover", 30, {"F1": 30, "F2": 0, "F3": 0})],
        machines=[{"id": "M1", "factory": "F1"}])
    svc, qdir = new_service(base, "q14", spec, anchors, seed=142)
    provision(svc, creds, fids=["F1"])

    oid = "F1-PO-Q14"
    svc.create_order("F1", oid, {"Q14-B1": 10}, "M1")
    svc.print_batch("F1", oid, "Q14-B1", {"Q14-B1": 6})

    # Machine-only restart: replace the handler on the SAME network from disk.
    svc.net.register("machine-M1",
                      PrintMachine.reopen(os.path.join(qdir, "machines", "M1")))
    st = svc.machine_status("M1", oid, fid="F1")
    check("仅印机重启：批次与累计印数延续（6 册/1 批）",
          st.get("ok") and st["printed"] == {"Q14-B1": 6}
          and len(st["batches"]) == 1, str(st)[:160])
    pb = svc.print_batch("F1", oid, "Q14-B2", {"Q14-B1": 4})
    check("印机单独重启后可继续分批并印满 10", pb.get("ok"), str(pb)[:160])

    # Ledger-only restart: replace the ledger handler from its own disk.
    lpath = os.path.join(qdir, "factories", "F1", "ledger")
    svc.net.register("factory-F1", QuotaLedger.reopen(lpath, anchors))
    q = svc.query_order("F1", oid)
    check("仅台账重启：印单仍 RESERVED 且内容不变",
          q.get("ok") and q["order"]["state"] == "RESERVED"
          and q["order"]["items"] == [{"book_id": "Q14-B1", "copies": 10}],
          str(q)[:160])
    b = book_bucket(svc, "F1", "Q14-B1")
    check("仅台账重启：占用 10、可用 20 延续",
          b["order_reserved"] == 10 and b["available"] == 20, str(b))

    s = svc.settle_order("F1", oid)
    check("两个组件分别重启后结算成功（印 10 返 0）",
          s["status"] == SETTLED
          and s["order"]["settlement"]["printed"] == {"Q14-B1": 10}, str(s)[:160])
    check("Q14 结算后守恒", svc.conservation()["ok"])

    # A transfer survives a ledger-only restart mid-flight and cancels.
    tid = "F1-X-Q14"
    svc.create_transfer("F1", tid, {"Q14-B1": 5}, "F2")
    svc.net.register("factory-F1", QuotaLedger.reopen(lpath, anchors))
    tq = svc.query_transfer("F1", tid)
    check("台账单独重启后移交记录 INIT 且锁定 5 延续",
          tq["transfer"]["local_state"] == "INIT"
          and book_bucket(svc, "F1", "Q14-B1")["transfer_out_pending"] == 5,
          str(tq)[:160])
    c = svc.cancel_transfer("F1", tid)
    check("重启后的台账凭原移交单取消，5 册整单退回可用（20）",
          c.get("outcome") == "ABORTED"
          and book_bucket(svc, "F1", "Q14-B1")["available"] == 20
          and book_bucket(svc, "F1", "Q14-B1")["transfer_out_pending"] == 0,
          str(c)[:160])
    check("Q14 移交后守恒", svc.conservation()["ok"])


# -- main -------------------------------------------------------------------

def main():
    base = tempfile.mkdtemp(prefix="quota-tests-")
    print("quota test workspace:", base)
    try:
        test_config_contract_and_independent_disks(base)
        test_order_credential_gate_atomic_reservation_idempotency(base)
        test_batches_unique_no_overprint_lost_receipt_restart(base)
        test_settlement_reconcile_restart_idempotent(base)
        test_early_stop_machine_outage_locking_and_resume(base)
        test_transfer_whole_sheet_atomic_and_usable_after_receipt(base)
        test_transfer_cancel_returns_whole_sheet(base)
        test_cancel_accept_race_deterministic_and_loss_wait(base)
        test_randomized_race_many_seeds_with_restart(base)
        test_restart_and_partition_recovery_transfer_original_id(base)
        test_chain_transfer_and_reprint_to_third_factory(base)
        test_late_and_duplicate_requests_converge(base)
        test_randomized_soak(base)
        test_service_entry_surface(base)
        test_independent_component_restarts(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)

    print("\n" + "#" * 74)
    print(f"QUOTA RESULT: {PASS} passed, {FAIL} failed")
    print("#" * 74)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
