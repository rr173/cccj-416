"""Narrated end-to-end demo: print-quota ledger + cross-factory transfer.

Run:  python3 tests/demo_quota.py

Everything reuses the existing simulated environment: the three-witness
Paxos service issues book-number credentials (offline-verifiable Ed25519
credentials), and the new quota layer runs over the same virtual-time
network with independent disks for every factory ledger and print machine.
No real printing, no new witness cluster.

The script is deterministic (fixed seeds) and ends with assertions plus a
conservation table. It exits non-zero if any invariant breaks.
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from witness.cluster import build_cluster
from witness.publisher import Publisher
from witness.printworks import setup_environment, reopen_environment
from witness.quota import RECEIVED, RETURNED, WAIT, SETTLED

WITNESSES = ["w1", "w2", "w3"]

# ---------------------------------------------------------------------------
# Scripted configuration: three issued books, caps and initial factory shares
# (each book's shares sum exactly to its cap).
# ---------------------------------------------------------------------------
BOOKS = [
    ("ISBN-2026-001", b"\xe5\xb0\x81\xe9\x9d\xa2\xe3\x80\x82\xe6\x98\xa5 "
                       b"(cover-spring)", 100,
     {"F1": 50, "F2": 30, "F3": 20}),
    ("ISBN-2026-002", b"\xe5\xb0\x81\xe9\x9d\xa2\xe3\x80\x82\xe5\xa4\x8f "
                       b"(cover-summer)", 60,
     {"F1": 20, "F2": 25, "F3": 15}),
    ("ISBN-2026-003", b"\xe5\xb0\x81\xe9\x9d\xa2\xe3\x80\x82\xe7\xa7\x8b "
                       b"(cover-autumn)", 40,
     {"F1": 10, "F2": 10, "F3": 20}),
]
FACTORY_LABEL = {"F1": "印厂甲", "F2": "印厂乙", "F3": "印厂丙"}


def line(t=""):
    print(t)


def ok(cond, msg):
    if not cond:
        raise AssertionError(msg)
    print(f"    ✓ {msg}")


def bucket(svc, fid, book):
    return svc.query_factory(fid)["factory"]["books"][book]


def show_book_table(svc, title):
    line(f"\n    【{title}】各厂每书四桶（可用 / 印单占用 / 已确认实印 / 移交发出中）")
    for book, value, cap, shares in BOOKS:
        cells = []
        for fid in ("F1", "F2", "F3"):
            b = bucket(svc, fid, book)
            cells.append(
                f"{FACTORY_LABEL[fid]}: 可{b['available']} "
                f"占{b['order_reserved']} 印{b['printed_confirmed']} "
                f"移{b['transfer_out_pending']}"
                + (f" 收待{b['transfer_in_pending']}"
                   if b["transfer_in_pending"] else ""))
        line(f"      {book} 上限{cap}｜" + "　".join(cells))


def race_queue(svc, sender, receiver, tid, h, order):
    """Queue cancel (sender self) and accept (receiver->sender) as events."""
    resps = {}
    specs = {
        "cancel": (f"factory-{sender}", f"factory-{sender}",
                   {"kind": "TRANSFER_CANCEL", "transfer_id": tid}),
        "accept": (f"factory-{receiver}", f"factory-{sender}",
                   {"kind": "XFER_ACCEPT", "transfer_id": tid,
                    "content_hash": h}),
    }
    for key in order:
        src, dst, req = specs[key]
        svc.send_raw(src, dst, req,
                      on_response=lambda r, k=key: resps.setdefault(k, r))
    svc.run_network()
    return resps


def main():
    base = tempfile.mkdtemp(prefix="quota-demo-")
    line("=" * 78)
    line("印量台账 + 跨厂移交服务 · 叙事演示（全部落盘/网络/印制均为模拟）")
    line("工作区: " + base)
    line("=" * 78)

    # ---- 0. Existing witness service issues the three book credentials ----
    line("\n[0] 沿用既有发号见证服务：三个书号各取得法定人数 Ed25519 凭据")
    wdir = os.path.join(base, "witness")
    _netw, _w, anchors = build_cluster(wdir, seed=20261204)
    issuer = Publisher("demo-issuer", _netw, WITNESSES,
                       os.path.join(wdir, "desk"))
    issuer.bootstrap()
    creds = {}
    for book, value, _cap, _sh in BOOKS:
        res = issuer.issue(book, value, anchors)
        ok(res.status == "ISSUED", f"{book} 发号成功，凭据含 "
                                  f"{len(res.credential['entries'])} 个见证签名")
        creds[book] = res.credential

    # ---- 1. Quota configuration and environment --------------------------
    line("\n[1] 配置印量上限与各厂初始份额（每书份额合计=上限），组建台账/印机")
    spec = {
        "factories": ["F1", "F2", "F3"],
        "machines": [{"id": "M1", "factory": "F1"},
                     {"id": "M1B", "factory": "F1"},
                     {"id": "M2", "factory": "F2"},
                     {"id": "M3", "factory": "F3"}],
        "books": {b: {"value": v, "cap": c, "shares": sh}
                  for b, v, c, sh in BOOKS},
    }
    qdir = os.path.join(base, "quota")
    svc = setup_environment(qdir, spec, anchors, seed=77)
    install = svc.install_credentials(creds)
    ok(all(r.get("ok") for f in install.values() for r in f.values()),
       "三份书号凭据已离线验签并写入各厂独立台账")
    show_book_table(svc, "初始台账")
    ok(svc.conservation()["ok"], "初始全局守恒：四桶合计=各书上限")

    # ---- 2. Print order: credential gate + atomic reservation -----------
    line("\n[2] 印单 F1-PO-DEMO-1：{B1:30, B2:10}，开单时用现有凭据验证书号+摘要")
    r = svc.create_order("F1", "F1-PO-DEMO-1",
                         {"ISBN-2026-001": 30, "ISBN-2026-002": 10}, "M1")
    ok(r.get("ok") and r["order"]["state"] == "RESERVED", "整单校验通过并一次性占用额度")
    b1 = bucket(svc, "F1", "ISBN-2026-001")
    b2 = bucket(svc, "F1", "ISBN-2026-002")
    ok((b1["available"], b1["order_reserved"]) == (20, 30),
       f"B1 可用 50→20、占用 30（实际 {b1['available']}/{b1['order_reserved']}）")
    ok((b2["available"], b2["order_reserved"]) == (10, 10),
       f"B2 可用 20→10、占用 10（实际 {b2['available']}/{b2['order_reserved']}）")

    line("    负例 A：把凭据摘要换成别的字节（签名仍在），安装即被离线验签拒绝")
    forged = dict(creds["ISBN-2026-001"])
    forged["value_hex"] = b"cover-spring-FORGED".hex()
    fr = svc.install_credential("F1", "ISBN-2026-001", forged)
    ok(not fr.get("ok") and fr.get("code") == "CREDENTIAL_INVALID",
       f"篡改凭据被拒（{fr.get('code')}），台账凭据保持原摘要")

    line("    负例 B：印单中 B2 要 999 册，超出可用 10 —— 整单拒绝，合格行也不占用")
    bad = svc.create_order("F1", "F1-PO-DEMO-BAD",
                           {"ISBN-2026-001": 5, "ISBN-2026-002": 999}, "M1")
    ok(not bad.get("ok") and bad.get("code") == "INSUFFICIENT_QUOTA",
       f"整单原子拒绝（{bad.get('code')}，短缺 {bad.get('shortages')}）")
    ok((bucket(svc, "F1", "ISBN-2026-001")["available"],
        bucket(svc, "F1", "ISBN-2026-001")["order_reserved"]) == (20, 30),
       "B1 的 5 册未被预留（无部分占用）")

    line("    重试：同单号同内容（行序调换）→ 原单回放；同号改内容 → 拒绝")
    rt = svc.create_order("F1", "F1-PO-DEMO-1",
                           {"ISBN-2026-002": 10, "ISBN-2026-001": 30}, "M1")
    ok(rt.get("replayed") is True, "同号同内容重试得到原印单，不二次占用")
    cm = svc.create_order("F1", "F1-PO-DEMO-1",
                           {"ISBN-2026-001": 31, "ISBN-2026-002": 10}, "M1")
    ok(not cm.get("ok") and cm.get("code") == "CONTENT_MISMATCH",
       "同号改内容被拒 CONTENT_MISMATCH")

    # ---- 3. Batches, lost receipt, restart, settlement -------------------
    line("\n[3] 印机 M1 分三批完成印单；第二批回执被网络吞掉（印机已落盘）")
    line("    批次 DB-1：B1×12 + B2×4")
    p1 = svc.print_batch("F1", "F1-PO-DEMO-1", "F1-M1-DB-1",
                         {"ISBN-2026-001": 12, "ISBN-2026-002": 4})
    ok(p1.get("ok"), f"DB-1 回执 seq={p1['receipt']['seq']}")

    lost_id = "F1-M1-DB-2"
    armed = {"done": False}

    def swallow_db2(resp):
        rcpt = resp.get("receipt")
        if rcpt and rcpt.get("batch_id") == lost_id and not armed["done"]:
            armed["done"] = True
            return False  # reply lost AFTER the machine durably recorded it
        return True

    svc.net.intercept_replies("machine-M1", "factory-F1", swallow_db2)
    line("    批次 DB-2：B1×8 + B2×6 —— 回执丢失，调用方只得到 UNREACHABLE")
    lost_call = svc.print_batch("F1", "F1-PO-DEMO-1", lost_id,
                                {"ISBN-2026-001": 8, "ISBN-2026-002": 6})
    ok(not lost_call.get("ok") and lost_call.get("code") == "UNREACHABLE",
       "不臆测成败：同一批次号+内容稍后原样重试")
    svc.net.clear_interceptors()
    st = svc.machine_status("M1", "F1-PO-DEMO-1", fid="F1")
    ok(st["printed"] == {"ISBN-2026-001": 20, "ISBN-2026-002": 10},
       "印机独立磁盘已保留 DB-2 实印（B1 累计20/B2 累计10）")
    p2 = svc.print_batch("F1", "F1-PO-DEMO-1", lost_id,
                         {"ISBN-2026-001": 8, "ISBN-2026-002": 6})
    ok(p2.get("ok") and p2.get("replayed") is True
       and p2["receipt"]["seq"] == 2, "重试取回 DB-2 原回执（未重复印）")

    p3 = svc.print_batch("F1", "F1-PO-DEMO-1", "F1-M1-DB-3",
                         {"ISBN-2026-001": 10})
    ok(p3.get("ok"), "DB-3：B1×10，B1 合计正好 30")
    over = svc.print_batch("F1", "F1-PO-DEMO-1", "F1-M1-DB-OVER",
                           {"ISBN-2026-001": 1})
    ok(not over.get("ok") and over.get("code") == "OVERPRINT",
       "任何超出印单册数的批次被印机拒绝（不能超印）")

    line("\n    模拟台账端与印机同时重启：丢弃内存对象，凭各自磁盘重开")
    svc = reopen_environment(qdir, anchors, seed=78)
    q = svc.query_order("F1", "F1-PO-DEMO-1")
    ok(q["order"]["state"] == "RESERVED", "重启后印单仍在、额度仍锁定待结算")

    line("    结算：先确认印机停止接单，再取权威实印与全部回执，最后返还未印")
    s = svc.settle_order("F1", "F1-PO-DEMO-1")
    ok(s["status"] == SETTLED, "结算完成 SETTLED")
    stl = s["order"]["settlement"]
    ok(stl["printed"] == {"ISBN-2026-001": 30, "ISBN-2026-002": 10}
       and stl["released"] == {"ISBN-2026-001": 0, "ISBN-2026-002": 0},
       f"实印 {stl['printed']}，未印返还 {stl['released']}")
    ok(len(stl["batches"]) == 3
       and [b["batch_id"] for b in stl["batches"]]
       == ["F1-M1-DB-1", "F1-M1-DB-2", "F1-M1-DB-3"],
       "三张批次回执（含曾丢失的 DB-2）全部随结算永久归档")
    show_book_table(svc, "PO-DEMO-1 结算后")

    # ---- 4. Early stop + machine outage + unrelated work ----------------
    line("\n[4] 提前停印 PO-DEMO-2（B1×20）：印了 7 册后印机失联")
    svc.create_order("F1", "F1-PO-DEMO-2", {"ISBN-2026-001": 20}, "M1")
    svc.print_batch("F1", "F1-PO-DEMO-2", "F1-M1-DC-1", {"ISBN-2026-001": 7})
    svc.net.isolate("machine-M1")
    sw = svc.settle_order("F1", "F1-PO-DEMO-2")
    ok(sw["status"] == WAIT, "印机失联/停止未确认 → 结算显示 WAIT")
    bb = bucket(svc, "F1", "ISBN-2026-001")
    ok((bb["available"], bb["order_reserved"]) == (0, 20),
       "20 册全部留在印单占用中，未印部分绝不提前返还")
    extra = svc.create_order("F1", "F1-PO-DEMO-2-EXTRA",
                             {"ISBN-2026-001": 1}, "M1")
    ok(not extra.get("ok") and extra.get("code") == "INSUFFICIENT_QUOTA",
       "可能仍被印出的锁定份额不能拿去做别的印单")

    line("    无关份额照常使用：B3 的 4 册在 F1 的另一台印机 M1B 上完成")
    o3 = svc.create_order("F1", "F1-PO-DEMO-3", {"ISBN-2026-003": 4}, "M1B")
    ok(o3.get("ok"), "B3 份额与 M1 失联无关，开单成功")
    pb3 = svc.print_batch("F1", "F1-PO-DEMO-3", "F1-M1B-DD-1",
                          {"ISBN-2026-003": 4}, machine_id="M1B")
    ok(pb3.get("ok"), "M1B 正常分批印制")
    s3 = svc.settle_order("F1", "F1-PO-DEMO-3")
    ok(s3["status"] == SETTLED, "无关印单独立结算完成")

    line("    通信恢复：凭原单号续办 PO-DEMO-2 结算")
    svc.net.heal()
    s2 = svc.settle_order("F1", "F1-PO-DEMO-2")
    ok(s2["status"] == SETTLED
       and s2["order"]["settlement"]["printed"] == {"ISBN-2026-001": 7}
       and s2["order"]["settlement"]["released"] == {"ISBN-2026-001": 13},
       "印机权威实印 7，未印 13 返还厂内可用额度")
    late = svc.print_batch("F1", "F1-PO-DEMO-2", "F1-M1-DC-LATE",
                           {"ISBN-2026-001": 1})
    ok(not late.get("ok") and late.get("code") == "ORDER_STOPPED",
       "停印确认后迟到的新批次被拒（不再接受该单后续印制）")
    show_book_table(svc, "停印结算后（F1 B1 返 13、B3 已印 4）")

    # ---- 5. Transfer race: two interleaving outcomes --------------------
    line("\n[5] 跨厂移交：取消与接收交错的两种确定结局（事件队列序列化）")
    svc.net.min_delay = svc.net.max_delay = 0.0  # 确定性投递顺序

    line("    竞态 A：F1→F2 移交 B1×10；ACCEPT 事件先于 CANCEL 到达发出厂")
    tidA = "F1-X-DEMO-A"
    svc.create_transfer("F1", tidA, {"ISBN-2026-001": 10}, "F2")
    hA = svc.query_transfer("F1", tidA)["transfer"]["content_hash"]
    ra = race_queue(svc, "F1", "F2", tidA, hA, ["accept", "cancel"])
    ok(ra["accept"].get("outcome") == "COMMITTED"
       and ra["cancel"].get("outcome") == "COMMITTED",
       "接收先取得发出厂的持久决定 COMMITTED；取消回放同一终局")
    rvA = svc.reconcile_transfer("F2", tidA)
    ok(rvA["transfer"]["status"] == RECEIVED, "F2 凭原移交单收敛为 RECEIVED")
    ok(bucket(svc, "F1", "ISBN-2026-001")["available"] == 3
       and bucket(svc, "F2", "ISBN-2026-001")["available"] == 40,
       "结局A余额：F1 B1 13-10=3（份额出清），F2 30+10=40（仅入账一次）")

    line("    竞态 B：F2→F3 移交 B2×5；CANCEL 先于 ACCEPT 到达发出厂")
    tidB = "F2-X-DEMO-B"
    svc.create_transfer("F2", tidB, {"ISBN-2026-002": 5}, "F3")
    hB = svc.query_transfer("F2", tidB)["transfer"]["content_hash"]
    rb = race_queue(svc, "F2", "F3", tidB, hB, ["cancel", "accept"])
    ok(rb["cancel"].get("outcome") == "ABORTED"
       and rb["accept"].get("code") == "CANCELLED",
       "取消先落盘 ABORTED；交错的接收被确定性拒绝")
    rvB = svc.reconcile_transfer("F3", tidB)
    ok(rvB["transfer"]["status"] == RETURNED, "F3 收敛为 RETURNED（整单未取得）")
    ok(bucket(svc, "F2", "ISBN-2026-002")["available"] == 25
       and bucket(svc, "F3", "ISBN-2026-002")["available"] == 15,
       "结局B余额：整单退回 F2（B2 仍 25），F3 不变（15）")

    line("    等待语义：F3→F2 移交 B3×5 期间两厂断链，接收只能看到 WAIT")
    tidC = "F3-X-DEMO-C"
    svc.create_transfer("F3", tidC, {"ISBN-2026-003": 5}, "F2")
    svc.net.partition(["factory-F2"], ["factory-F3"])
    wa = svc.accept_transfer("F2", tidC)
    ok(wa["status"] == WAIT and wa.get("code") == "UNREACHABLE",
       "通信中断时显示 WAIT，绝不凭超时退回或入账")
    ok(bucket(svc, "F3", "ISBN-2026-003")["transfer_out_pending"] == 5
       and bucket(svc, "F2", "ISBN-2026-003")["available"] == 10,
       "WAIT 期间 5 册仍锁定在 F3 移交桶，F2 未增加")
    svc.cancel_transfer("F3", tidC)  # 发出厂本地决定，不受 F2 断链影响
    svc.net.heal()
    rc = svc.reconcile_transfer("F2", tidC)
    ok(rc["transfer"]["status"] == RETURNED
       and bucket(svc, "F3", "ISBN-2026-003")["available"] == 20,
       "恢复通信后凭原单续办：取消结局传播，整单退回 F3（B3 复原 20）")

    # ---- 6. Chain transfer to third factory + reprint + restart resume ---
    line("\n[6] 链式移交：F2 把已取得的 B1×10 与自有 B2×6 组成整张单再移交 F3")
    tidD = "F2-X-DEMO-D"
    cd = svc.create_transfer("F2", tidD,
                             {"ISBN-2026-001": 10, "ISBN-2026-002": 6}, "F3")
    ok(cd.get("ok") and cd.get("offer_acked"), "整张移交单（跨两书号）创建并送达")
    ad = svc.accept_transfer("F3", tidD)
    ok(ad["status"] == RECEIVED, "F3 整单取得后才可使用")
    ok((bucket(svc, "F3", "ISBN-2026-001")["available"],
        bucket(svc, "F3", "ISBN-2026-002")["available"]) == (30, 21),
       "F3 入账 B1 20+10=30、B2 15+6=21")

    line("    F3 立即用这批额度开印单 F3-PO-DEMO-4 并分批结算")
    svc.create_order("F3", "F3-PO-DEMO-4",
                     {"ISBN-2026-001": 10, "ISBN-2026-002": 6}, "M3")
    svc.print_batch("F3", "F3-PO-DEMO-4", "F3-M3-DE4-1",
                     {"ISBN-2026-001": 10})
    svc.print_batch("F3", "F3-PO-DEMO-4", "F3-M3-DE4-2",
                     {"ISBN-2026-002": 6})
    s4 = svc.settle_order("F3", "F3-PO-DEMO-4")
    ok(s4["status"] == SETTLED
       and s4["order"]["settlement"]["printed"]
       == {"ISBN-2026-001": 10, "ISBN-2026-002": 6},
       "再移交取得的额度已实际印制并确认")

    line("    最后一次整体重启：一张在途移交 F1→F2 凭原单号续办接收")
    tidE = "F1-X-DEMO-E"
    svc.create_transfer("F1", tidE, {"ISBN-2026-002": 4}, "F2")
    svc2 = reopen_environment(qdir, anchors, seed=79)
    ae = svc2.accept_transfer("F2", tidE)
    ok(ae["status"] == RECEIVED, "重启后用原移交单号完成接收，无需其他厂/见证在线")

    # ---- 7. Final accounting ------------------------------------------------
    line("\n[7] 最终台账与全部单号结局")
    show_book_table(svc2, "最终全局台账")
    cons = svc2.conservation()
    ok(cons["ok"], "全局守恒：每书 可用+占用+已确认实印+移交发出中 = 印量上限")

    line("\n    印单结局：")
    for fid in ("F1", "F2", "F3"):
        for o in svc2.query_factory(fid)["factory"]["orders"]:
            if o["order_id"].startswith(("F1-PO-DEMO", "F3-PO-DEMO")):
                extra = ""
                if o["state"] == SETTLED and o.get("settlement"):
                    stl = o["settlement"]
                    extra = (f" 实印={stl['printed']} 返还={stl['released']} "
                             f"回执={len(stl['batches'])}张")
                line(f"      {fid} {o['order_id']}: {o['state']}{extra}")
    line("\n    移交单结局：")
    seen = set()
    for fid in ("F1", "F2", "F3"):
        for t in svc2.query_factory(fid)["factory"]["transfers"]:
            if t["transfer_id"] in seen:
                continue
            seen.add(t["transfer_id"])
            line(f"      {t['transfer_id']}: {t['sender']}→{t['receiver']} "
                 f"内容={[(i['book_id'][-3:], i['copies']) for i in t['items']]} "
                 f"结局={t['status']}")

    # Cross-check the headline numbers one last time against conservation.
    for book, _v, cap, _sh in BOOKS:
        total = 0
        for fid in ("F1", "F2", "F3"):
            b = bucket(svc2, fid, book)
            total += (b["available"] + b["order_reserved"]
                      + b["printed_confirmed"] + b["transfer_out_pending"])
        ok(total == cap, f"{book} 四桶合计 {total} == 上限 {cap}")

    line("\n" + "=" * 78)
    line("演示结束：凭据校验、整单占用、分批回执、失联结算、移交竞态、")
    line("取消/接收唯一结局、重启续办与全局守恒全部按预期工作。")
    line("所有磁盘与网络均为模拟，无任何真实印机或新见证集群。")
    line("=" * 78)
    shutil.rmtree(base, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
