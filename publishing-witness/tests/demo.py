"""Narrated demonstration of the two headline failure cases from the brief.

Run:  python3 tests/demo.py

Everything is simulated: virtual network latency, partitions, independent
witness disks, and append-only printer decisions. No real printing occurs.
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from witness.cluster import build_cluster
from witness.publisher import Publisher, ISSUED, CONFLICT, UNAVAILABLE
from witness.printer import Printer

W = ["w1", "w2", "w3"]


def line(t=""):
    print(t)


def show_printer_verdict(printer, label, credential):
    ok, why = printer.accept(credential)
    value = bytes.fromhex(credential["value_hex"]).decode()
    signers = sorted(e["witness_id"] for e in credential["entries"])
    line(f"    {label}: 摘要={value!r} 签名见证={signers}")
    line(f"      -> 离线校验 {'通过，印制不可撤回' if ok else '拒绝'}（{why}）")
    return ok


def demo_half_then_takeover(base):
    line("=" * 74)
    line("情形 A：旧端给出 X，一位见证回包后断网；新端提议 Y；网络恢复")
    line("=" * 74)
    cdir = os.path.join(base, "case-a")
    net, witnesses, anchors = build_cluster(cdir, seed=7)
    old = Publisher("old-issuer", net, W, os.path.join(cdir, "desk-old"))
    old.bootstrap()
    book, x, y = "ISBN-9001", b"cover-X", b"cover-Y"

    cut = {"done": False}

    def cut_after_first_accept(resp):
        if resp.get("accepted_statement_hex") and not cut["done"]:
            cut["done"] = True
            holder = resp["witness_id"]
            line(f"[网络] {holder} 的 ACCEPTED 回包到达旧端，旧端随即整体断网")
            for w in W:
                net.blocked_links.add(frozenset(("old-issuer", w)))
        return True

    for w in W:
        net.intercept_replies(w, "old-issuer", cut_after_first_accept)

    res = old.issue(book, x, anchors)
    holders = [w for w in W
               if witnesses[w].store.get_instance(book)
               and witnesses[w].store.get_instance(book)["accepted_value_hex"] == x.hex()]
    line(f"[旧端] 发号结果: {res.status}；持久化 X 的见证: {holders}（仅一个）")

    # New issuer, partitioned away from the X holder at first.
    new = Publisher("new-issuer", net, W, os.path.join(cdir, "desk-new"))
    net.blocked_links.add(frozenset(("new-issuer", holders[0])))
    boot = new.bootstrap()
    line(f"[新端] 上线（旧端仍登记在网）；可达见证数={boot['reachable']}，"
         f"ballot 从 {new.state['ballot_counter']} 起编")
    res_y = new.issue(book, y, anchors)
    line(f"[新端] 提议 Y 的结果: {res_y.status}")

    net.heal()
    net.clear_interceptors()
    line("[网络] 分区恢复，两位存活见证可互通，收尾旧端的半提议")
    new.recover_pending(anchors)
    cred = new.collect_replay_credential(book)
    decided = bytes.fromhex(cred["value_hex"]).decode()
    line(f"[恢复] 该书号最终唯一公布摘要: {decided!r}")

    # Two printer groups fetch in original order; both are fully offline.
    p1, p2 = Printer("printer-group-1", anchors), Printer("printer-group-2", anchors)
    line("[印制] 两组印制方按原请求顺序分别取凭据，仅做本地校验：")
    cred_x = {"book_id": book, "value_hex": x.hex(), "entries": cred["entries"]}
    cred_y = {"book_id": book, "value_hex": y.hex(), "entries": cred["entries"]}
    ok_x = p1.can_validate(cred_x)
    ok_y = p2.can_validate(cred_y)
    line(f"    凭 X 请求得到的凭据校验: {'通过' if ok_x else '拒绝'}")
    line(f"    凭 Y 请求得到的凭据校验: {'通过' if ok_y else '拒绝'}")
    assert (ok_x + ok_y) == 1
    line("    => 两个下游不可能在相同书号验证两份不同书封。")
    show_printer_verdict(Printer("printer-final", anchors), "最终凭据", cred)


def demo_full_credential_lost(base):
    line("")
    line("=" * 74)
    line("情形 B：X 已取得完整凭据，但还没写入发行台就崩溃；重试")
    line("=" * 74)
    cdir = os.path.join(base, "case-b")
    net, witnesses, anchors = build_cluster(cdir, seed=11)
    desk = os.path.join(cdir, "desk-crashed")
    crashed = Publisher("crashed-issuer", net, W, desk)
    crashed.bootstrap()
    book, x = "ISBN-9002", b"cover-X-full"
    res = crashed.issue(book, x, anchors)
    line(f"[崩溃前] 三见证全部 accept: {len(res.credential['entries'])}/3 签名")
    shutil.rmtree(desk)  # crash before any desk write survives
    line("[崩溃] 发行台目录整体丢失，仅三个见证的独立磁盘保留事实")

    replacement = Publisher("replacement", net, W, os.path.join(cdir, "desk-new"))
    replacement.bootstrap()
    again = replacement.retry(book, x, anchors)
    line(f"[重试] 状态: {again.status}，拿回摘要: {again.value.decode()!r}")
    printer = Printer("printer-retry", anchors)
    ok, why = printer.accept(again.credential)
    line(f"[印制] 重建凭据离线校验: {'通过' if ok else '拒绝'}（{why}）")
    assert ok and again.value == x

    conflict = replacement.retry(book, b"cover-Y-other", anchors)
    line(f"[改要 Y] 返回 {conflict.status}，可验证的仍是 "
         f"{conflict.existing_value.decode()!r}")


def main():
    base = tempfile.mkdtemp(prefix="witness-demo-")
    line("演示工作区（模拟磁盘，运行后清理）: " + base)
    try:
        demo_half_then_takeover(base)
        demo_full_credential_lost(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    line("")
    line("演示结束：所有落盘与消息延迟均为模拟，无任何真实印制动作。")


if __name__ == "__main__":
    main()
