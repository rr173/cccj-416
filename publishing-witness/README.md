# 实验出版社 · 发号见证 + 印量台账与跨厂移交服务（Publishing Witness & Quota）

一个公开书号只能对应一份书封摘要。本仓库在既有 **三个独立见证 + 每书号一个 Paxos
实例** 的发号服务之上，新增了题目要求的 **印量台账** 与 **跨厂移交服务**：

- 配置给出每个已发书号（绑定唯一摘要）的印量上限与各厂初始份额，份额合计等于上限；
- 每个印厂的台账与每台模拟印机都有**独立磁盘**，离线仍可使用本厂可用份额；
- 印单在**现有 Ed25519 凭据离线验证书号+摘要**、且各书份额都足够时才整单原子占用；
- 印机分批持久记录、批次号唯一、不能超印；回执可丢失、台账与印机均可重启；
- 结算必须取得印机权威实印数与“已停止接单”确认，才把未印部分返还；失联/未确认时
  额度继续锁定；
- 跨厂移交以**整张移交单**为单位原子转移；取消与接收在发出厂的同一持久决策点
  序列化，交错后只有唯一结局（接收厂整单获得 / 整单退回发出厂）；不确定时显示
  `WAIT`，绝不凭超时退回；恢复后凭原单号续办，只需两厂在线。

所有磁盘落盘、消息延迟/丢包/分区、印机印制均为**模拟**，没有真实印机，也没有新建
见证集群（配额层复用发号集群产出的凭据与同一套虚拟网络/原子落盘设施）。

> 下文前半部分（“需求到设计的映射”起至“测试覆盖的安全/活性断言”）是发号见证
> 服务的原有说明；**印量台账与跨厂移交见文末「第二部分」**。

## 需求到设计的映射

| 题目要求 | 实现方式 |
|---|---|
| 一书号一书封，机房切换也不分叉 | 每个书号一个 Paxos 实例，3 见证、法定人数 2；任意两个法定人数相交（至少共享一个见证），不可能同时决定两个不同摘要 |
| 至多一个见证永久下线 | 2/3 多数派在缺一个节点时仍可工作 |
| 存活见证可靠按协议办事 | 见证在**回复前先 fsync 落盘**；只执行 Paxos 承诺/接受规则，无拜占庭行为 |
| 新发行端可在旧端仍回应时上线，编号与历史延续 | `bootstrap()` 从可达见证取最高 ballot 与全部已知书号，新端 ballot 严格更大、书号序列接续 |
| 旧端只提交一半的提议要能收尾 | 恢复时 `recover_pending()` 对所有有 accept 记录的书重跑 Paxos；Paxos 值规则强制沿用已接受值，半提议被完成而非覆盖 |
| 发行端能和两位见证通信即可努力完成发号 | 只需 2/3 可达即形成法定人数；不足时诚实返回 `UNAVAILABLE`，绝不发弱凭据 |
| 编辑重试拿到原摘要，或拿到另一摘要的可验证结果 | 重试天然幂等：已决定则经 REPLAY 重建原凭据（`ISSUED`）；异摘要返回带凭据的 `CONFLICT` |
| 印制方只看凭据+预置公钥，校验通过不可撤回 | 凭据 = ≥2 个不同见证对同一条 `ACCEPTED` 语句的 Ed25519 签名；`Printer` 纯离线验证，决定只追加不可改 |
| 两个下游不能在同书号验证两份不同书封 | 见 S3/S8：法定人数交集 + 签名语句绑定 `(书号, ballot, 摘要)`，伪造换值必然验签失败 |

## 协议要点

- **每个书号一个 Paxos 实例**，承诺（promise）按实例隔离；一个实例上的高
  ballot 不会阻塞另一个全新书号（回归测试 S10）。
- **Ballot = `(uint64 编号, 发行端 id)`**，字典序全序。新发行端引导后从
  `max(见证高水位)+1` 起编，避免与仍存活的旧端撞号。
- **被签名的语句**采用长度前缀的确定性二进制编码（非 JSON），签名只对应唯一
  字节串：
  - `ACCEPTED-v1(book, ballot, value)`：两个不同见证的该语句即构成印制凭据；
  - `PROMISE-v1(book, ballot, accepted_ballot, accepted_value)`。
- **凭据（credential）**：`{book_id, value_hex, entries[]}`，每个 entry 含
  见证 id、ballot、原始语句与 Ed25519 签名。校验时重新派生语句、用预置公钥验签，
  并要求至少两个**不同**见证且语句覆盖的书号/摘要与凭据完全一致。
- **REPLAY 只读接口**：见证用当前私钥对已落盘的 accept 事实重新签名，使发行端
  在原始回包丢失、甚至发行台整体损坏后，仍能从见证独立磁盘重建法定人数凭据。
- **持久化**：每个见证独立目录；状态写临时文件 → `fsync` → 原子 `rename` →
  目录 `fsync`。崩溃至多丢失在途操作，不破坏已接受事实。

## 密码学

环境无 pip，因此 `src/witness/ed25519.py` 是一份**零依赖、仅用标准库 SHA-512**
的 RFC 8032 Ed25519 实现（含 ref10 风格扩展坐标快速点乘）。正确性通过两层钉死：

1. RFC 8032 §7.1 官方测试向量逐字节比对；
2. 与系统 **OpenSSL 3.x 独立实现**对 0–1023 字节消息交叉验签，结果逐字节一致；
3. 篡改/换公钥/截断签名等 5 类负样本全部拒绝。

## 目录结构

```
publishing-witness/
├── README.md
├── src/witness/
│   ├── ed25519.py     # 零依赖 Ed25519（RFC 8032，扩展坐标）
│   ├── messages.py    # 被签名语句的规范化二进制编码与解析
│   ├── storage.py     # 见证/台账共用：原子写 + fsync
│   ├── node.py        # 见证节点：Paxos acceptor + 签名 + REPLAY/STATUS
│   ├── network.py     # 虚拟时钟网络：延迟/乱序/丢包/分区/下线/回包拦截
│   ├── publisher.py   # 发行端：引导、发号、重试、半提议收尾
│   ├── credential.py  # 凭据组装与印制方离线校验器
│   ├── printer.py     # 下游印制方：只追加、不可撤回的印制决定
│   ├── cluster.py     # 三见证集群工厂与磁盘重开
│   ├── canonical.py   # 【配额】规范化 JSON/内容哈希/行项归一化（幂等身份）
│   ├── quota.py       # 【配额】每厂持久台账：四桶额度 + 印单/移交状态机
│   ├── machine.py     # 【配额】模拟印机：持久批次、回执、超印/停印保护
│   └── printworks.py  # 【配额】PrintService 可调用入口 + 环境搭建/重启重开
└── tests/
    ├── test_ed25519_vectors.py  # RFC 向量 + OpenSSL 交叉验证
    ├── test_messages.py         # 语句编解码/ballot 序/畸形输入
    ├── test_scenarios.py        # S1–S10 端到端场景（72 项断言）
    ├── test_restart.py          # 见证进程重启后身份与状态延续
    ├── test_soak.py             # 20 随机种子对抗浸泡，240 书号零分叉
    ├── test_quota.py            # 【配额】Q1–Q14 共 217 项断言（含竞态/浸泡/独立重启）
    ├── demo.py                  # 发号服务两个故障情形的叙事演示
    ├── demo_quota.py            # 【配额】台账/移交全流程可复跑叙事演示
    └── run_all.sh               # 一键全测（7 层）
```

## 运行

无需安装任何第三方库（Python 3.11 标准库即可；密码学交叉验证可选地调用系统 openssl）。

```bash
# 发号服务题目两个故障情形的完整叙事
python3 tests/demo.py

# 配额台账/跨厂移交的完整叙事（固定种子，含竞态与重启）
python3 tests/demo_quota.py

# 全部测试（密码学 / 编码 / 发号 10 场景 / 重启 / 发号浸泡 /
#          配额 Q1–Q14 217 断言 / 配额叙事演示）
./tests/run_all.sh
```

只跑配额套件：`python3 tests/test_quota.py`（约 1 分钟，含 8 种子混合浸泡、
14 个随机竞态种子与组件独立重启）。

## 题目两个故障情形的结论

**情形 A —— 旧端给 X，仅一位见证回包后断网，新端提议 Y：**
旧端无法形成法定人数而 `UNAVAILABLE`，X 只在一个见证磁盘上；新端在两位可达
见证上完成 Paxos。网络恢复后，无论最终决定的是 X 还是 Y，全集群只有**一份**
摘要能凑齐两个不同见证的有效签名。两组印制方即便按原请求顺序各自取凭据，
对 X、Y 的两次离线校验中**至多一次通过**（见 `demo.py` 与 S3、S8）。

**情形 B —— X 已取得完整三签名凭据，但未写入发行台即崩溃：**
见证独立磁盘保留了全部 accept 事实。替换发行台重试时经 REPLAY 重建出原 X 的
法定人数凭据，离线校验通过；此时改要 Y 只会得到指向 X 的可验证 `CONFLICT`
（见 S4）。

## 测试覆盖的安全/活性断言（72 项）

- S1 正常发号、离线校验、重试幂等、异摘要冲突可验
- S2 一个见证永久下线，两位存活见证仍发号
- S3 半提议 + 新端接管，恢复后不分叉（题目情形 A）
- S4 完整凭据丢失后重试必得原值（题目情形 B）
- S5 两位可互通存活见证收尾旧端半提议
- S6 随机丢包/乱序下批量发号，全局一书号一书封
- S7 接管时 ballot 与书号历史延续
- S8 分区两侧各有状态，法定人数交集阻止分叉
- S9 不足法定人数诚实 `UNAVAILABLE`，不发弱凭据
- S10 多实例 ballot 隔离

浸泡测试另在 20 个随机种子、随机分区/丢包/单节点下线组合下发了 240 个书号，
**零分叉**，且每份持久化凭据都通过独立离线校验。

---

# 第二部分 · 印量台账与跨厂移交服务（Quota Ledger & Factory Transfer）

在发号服务保证“一书号一摘要、凭据可离线验”之后，本部分解决**限定印量在多个
印厂之间的分配、占用、结算与跨厂移交**。它不改动发号协议，只消费既有凭据与
预置见证公钥；配额网络是同一套 `Network` 模拟设施上的另一组端点。

## 需求到设计的映射（配额部分）

| 题目要求 | 实现方式 |
|---|---|
| 配置给出每书号摘要的印量上限与各厂初始份额，合计=上限 | `validate_config()` 强制每书 `sum(shares)==cap`、非负整数、印机所属厂存在、机器编号唯一；配置落盘 `config.json` |
| 每厂独立落盘，离线可用自己的份额 | 每厂 `factories/<fid>/ledger/ledger.json` 独立原子写；开单/查询是本厂端点 `factory-<fid>` 的自 RPC，凭据已存本厂磁盘，不依赖其他厂或见证在线 |
| 安排印单用现有凭据验证书号和摘要 | `ORDER_PUT` 对每个书号取本厂已存凭据，调 `verify_credential(cred, anchors, expected_book, config[book].value)`；凭据安装时也验一次；篡改/串书/弱签名一律 `CREDENTIAL_INVALID` |
| 印单含唯一单号与若干书号的正整数册数；各项都足且凭据有效才整单占用 | `normalize_items()` 强制正整数；先做全部凭据与全部余额检查，再在**一次原子写**中写印单并扣减所有行（`available→order_reserved`）；任一失败零改动 |
| 印机分批实印、批次唯一、不能超印 | `PrintMachine` 每批 `batch_id` 唯一；批前按印单计划累计校验 `已印+本批 ≤ 计划`，超额 `OVERPRINT` 且不落盘；批次先 fsync 再回回执 |
| 印机独立持久记录；回执可能丢失；台账/印机可重启 | 印机 `machines/<mid>/machine.json` 与台账同等级原子落盘；回执丢失后同 `batch_id+内容` 重试回放原回执（`replayed:true`）；`reopen_environment()` 从磁盘重开全部端点 |
| 完结/提前停印须确认实印数与不再接单，才返还未印 | `settle_order()`：台账置 `SETTLING`（额度继续锁定）→ 印机 `STOP`（持久停单）→ `STATUS` 取权威 `printed` 与全部回执 → 台账一次原子结算 `reserved-=q, printed+=p, available+=q-p`；任一确认缺失返回 `WAIT`，不释放 |
| 已印事实永久保留；失联/停止未确认时锁定份额不得他用 | 印机批次只追加；结算前整单数量留在 `order_reserved`，新单只能动用 `available`；`SETTLING` 跨重启保持 |
| 恢复后凭原单号续办；已完成批次重取原回执；停后无新批次 | 结算/批次全部按原 id 幂等；`MACHINE_RECEIPT` 单取回执；停单后任何批次（含迟到/乱序）返回 `ORDER_STOPPED` |
| 无关可用份额照常使用 | 锁定只影响该印单对应书号的 `reserved`；其他书号、其他印机、本厂其余 `available` 不受影响（Q5 用第二台印机 M1B 演示） |
| 跨厂把各书号的一组可用份额作为**整张移交单**转移 | 移交单含多行 `{book,copies}`，在一次状态写中锁定全部行；接收方 `TRANSFER_APPLY_COMMIT` 一次给所有行入账，此前任何行都不可用 |
| 接收厂取得整单才可用；发出厂不得继续用移交份额 | 创建即 `available→transfer_out`；提交前发出厂可用余额不含该批；接收方入账前余额不变，只在查询中显示 `transfer_in_pending` |
| 取消与接收交错只有一个结局；不确定显示 WAIT，不凭超时退回 | 发出厂台账是唯一**持久决策点**：`TRANSFER_CANCEL` 与 `XFER_ACCEPT` 都是发到 `factory-<sender>` 的排队事件，单线程串行处理，`INIT→COMMITTED/ABORTED` 一次原子写；先处理者胜，后到者得终局回放/拒绝。RPC 超时/断链只返回 `WAIT`，**没有任何超时驱动的状态迁移** |
| 已取得额度可继续印制或再移交第三厂 | 入账即进 `available`，可开印单或作为新移交单内容（Q10 精确到册的链式守恒） |
| 两厂恢复通信后凭原移交单续办，无需其他厂在线 | `reconcile_transfer()` 只在两厂端点间用 `XFER_QUERY/XFER_DECISION` 收敛；配额网络不含见证节点 |
| 印单/批次/移交同号同内容重试、改内容拒绝；编号按发起厂区分 | 三类对象均以 `(id, canonical_content_hash)` 做幂等身份：同 id 同内容回放原结果，异内容 `CONTENT_MISMATCH`；推荐 id 带厂/机前缀（`F1-PO-0001`、`F1-M1-B-1`、`F1-X-0001`） |
| 查询区分四类份额并能按单查确定结局与回执 | `QUERY_FACTORY` 返回每书 `available / order_reserved / printed_confirmed / transfer_out_pending / transfer_in_pending`；`QUERY_ORDER` 返回状态与结算回执；`QUERY_TRANSFER` 返回 `WAIT/RECEIVED/RETURNED` |
| 断链、响应丢失、迟到请求、独立重启不重复使用额度 | 全局不变量 `Σ_f(available+order_reserved+printed_confirmed+transfer_out) == cap`（每书）；Q1–Q14 共 217 断言 + 14 随机竞态种子 + 8 种子混合浸泡（44 印单/43 移交）全程断言守恒；Q14 另测台账/印机分别独立重启 |

## 台账的四个桶与守恒式

每个厂、每本书维护四个整数桶（`ledger.json` 内 `balances[book]`）：

- `available` —— **可用**：可开新印单或发起移交；
- `order_reserved` —— **印单占用**：已整单预留、尚未结算释放（印机已印但
  回执未对账的册数也仍在这个桶里，因此不会被重复动用）；
- `printed_confirmed` —— **已确认实际印数**：结算时凭印机持久记录确认的
  累计印成数（永久事实）；
- `transfer_out` —— **移交中（发出）**：已锁定、等待取消/接收最终结局的份额。

接收方未完结的入站移交不进任何余额桶，只在移交记录里并以
`transfer_in_pending` 出现在查询中。所有迁移都保持：

```
开单预留:  available -= q,  order_reserved += q
结算印 p 返 u=q-p: order_reserved -= q, printed += p, available += u
发起移交 t: available -= t, transfer_out += t
移交提交:  发出厂 transfer_out -= t（份额离厂）；接收厂 available += t
移交取消:  发出厂 transfer_out -= t, available += t（整单退回）
```

因此任意时刻、任意故障组合下：

```
对每本书:  Σ_厂 (available + order_reserved + printed_confirmed + transfer_out) == cap
```

`PrintService.conservation()` 实时计算并校验（含非负检查），测试在每个场景
步骤后调用。

## 移交协议（两厂、幂等、决策点串行化）

端点：每厂一个台账处理器 `factory-<fid>`；每台印机一个处理器
`machine-<mid>`。所有消息都是 `Network` 上的字典 RPC，可被延迟/乱序/丢包/
分区/回包拦截。

```
发送厂 F1  create_transfer(tid, items, F2)
   本地 ORDER 式原子操作 TRANSFER_NEW：校验+锁份额，记录 tid=INIT（落盘）
   ── XFER_OFFER(tid, items, hash) ──▶ 接收厂 F2 持久记录 OFFERED（不入账）

接收厂 F2  accept_transfer(tid)
   ── XFER_ACCEPT(tid, hash) ───────▶ 发送厂 F1（竞态决策点）
        F1: INIT ──首次持久决策──▶ COMMITTED：清 transfer_out，回 COMMITTED
        （若已 ABORTED：回 CANCELLED/ABORTED；若已 COMMITTED：回放）
   F2 收到 COMMITTED → TRANSFER_APPLY_COMMIT：整单原子入 available（幂等）

发送厂 F1  cancel_transfer(tid)
   本地 TRANSFER_CANCEL（同样在 F1 决策点）:
        INIT ──▶ ABORTED：transfer_out 整单退回 available（原子）
   并尽力 ── XFER_DECISION(ABORTED) ──▶ F2；丢失则由 reconcile 补推

恢复/修复  reconcile_transfer(fid, tid)
   发送厂侧：终局则向对方推 XFER_DECISION；INIT 则仍 WAIT
   接收厂侧：OFFERED 则 XFER_QUERY 发送厂；COMMITTED→入账，ABORTED→标记
```

关键安全性来自三点：(1) 决策只在发送厂台账的一次原子状态写中发生，取消与接收
请求经事件队列串行到达，不存在两个并发决策；(2) 所有消息按
`tid + content_hash` 幂等，重复/迟到/重放只返回同一结果；(3) 任何 RPC 失败
都不改变状态，调用方得到 `WAIT/UNREACHABLE` 后用原 id 重试或 reconcile——
**超时永远不会触发退回或入账**。

## 可调用服务入口（快速使用）

```python
import sys; sys.path.insert(0, "src")
from witness.cluster import build_cluster
from witness.publisher import Publisher
from witness.printworks import setup_environment, reopen_environment

# 1) 复用既有发号服务，拿到书号凭据（也可由你的发行流程提供）
net_w, _w, anchors = build_cluster("/tmp/witness", seed=1)
pub = Publisher("issuer", net_w, ["w1","w2","w3"], "/tmp/witness/desk")
pub.bootstrap()
res = pub.issue("ISBN-1", b"cover-summary-X", anchors)   # status == ISSUED
cred = res.credential

# 2) 配置印量上限与三厂初始份额（合计必须等于 cap）
spec = {
  "factories": ["F1", "F2", "F3"],
  "machines":  [{"id": "M1", "factory": "F1"},
                {"id": "M2", "factory": "F2"}],
  "books": {
    "ISBN-1": {"value": b"cover-summary-X", "cap": 100,
               "shares": {"F1": 50, "F2": 30, "F3": 20}},
  },
}
svc = setup_environment("/tmp/quota", spec, anchors, seed=7)
svc.install_credential("F1", "ISBN-1", cred)   # 离线验签并持久化

# 3) 印单：整单原子占用（同 id 同内容重试安全；改内容报 CONTENT_MISMATCH）
svc.create_order("F1", "F1-PO-0001", {"ISBN-1": 20}, machine_id="M1")

# 4) 分批印制（批次号唯一；同批重试取回原回执；超额被拒）
svc.print_batch("F1", "F1-PO-0001", "F1-M1-B-1", {"ISBN-1": 12})
svc.print_batch("F1", "F1-PO-0001", "F1-M1-B-2", {"ISBN-1": 8})

# 5) 结算：确认停印+实印后返还未印；故障时返回 status=WAIT，可反复重试
out = svc.settle_order("F1", "F1-PO-0001")
assert out["status"] == "SETTLED"

# 6) 跨厂整张移交与接收/取消/对账
svc.create_transfer("F1", "F1-X-0001", {"ISBN-1": 10}, to_fid="F2")
svc.accept_transfer("F2", "F1-X-0001")          # -> status RECEIVED
# svc.cancel_transfer("F1", "F1-X-0001")        # 或整单退回
svc.reconcile_transfer("F2", "F1-X-0001")       # 断链/重启后的续办

# 7) 查询四类份额与按单结局
svc.query_factory("F1")      # books[book] 含 available/order_reserved/...
svc.query_order("F1", "F1-PO-0001")
svc.query_transfer("F2", "F1-X-0001")
svc.conservation()           # 全局守恒校验

# 8) 全部台账/印机重启后从磁盘重开（新模拟网络，事实与身份延续）
svc2 = reopen_environment("/tmp/quota", anchors, seed=9)
```

直接驱动底层 RPC 做故障注入也完全支持：`svc.net` 是公开的 `Network`，可用
`partition / isolate / set_loss / intercept_replies / send_raw /
run_until_idle` 复现断链、丢请求、吞回包与事件交错（见 `tests/test_quota.py`
Q8 的竞态队列写法）。

## 磁盘布局

```
<base>/
├── config.json                         # 校验后的配额配置（重启重建环境用）
├── factories/<fid>/ledger/ledger.json  # 该厂：配置快照/四桶/凭据/印单/移交/计数器
└── machines/<mid>/machine.json         # 该印机：印单计划/停印标记/全部批次回执
```

所有写操作都是“临时文件 → `flush+fsync` → 原子 `rename` → 目录 fsync”
（复用 `storage._atomic_write`），崩溃至多丢失在途操作；每个对象的状态迁移
与余额变更在同一个 JSON 原子写内提交。

## 配额测试地图（`tests/test_quota.py`，217 项断言）

- **Q1** 配置契约（份额合计=上限、负份额/未知厂/重机号拒绝）与三厂三机独立落盘；
- **Q2** 凭据门禁（篡改摘要/串书号/未安装均拒）、整单原子性（超额行零占用）、
  正整数约束、同号同内容幂等、改内容 `CONTENT_MISMATCH`；
- **Q3** 多批次累计、`OVERPRINT` 不落盘、批次幂等回放/改内容拒绝、回执丢失后
  同号取回原回执、`MACHINE_RECEIPT`、印机+台账重启延续；
- **Q4** 结算实印/返还精确数字、双重启后续办、结算幂等不二次返还、结算回包丢失
  后查询收敛、回执与印机记录逐张一致；
- **Q5** 印机失联 `WAIT` 锁定、锁定份额不能开新单、第二台印机处理无关份额、
  恢复凭原单结算（印 7 返 13）、停后迟到批次 `ORDER_STOPPED`、停止回包丢失重试；
- **Q6** 移交整张原子锁定/入账、接收前不可用、接收后恰好可开整单印单、
  重复接收/重复 offer 不重复入账、改内容/改接收厂拒绝；
- **Q7** 取消整单退回、决策通知收敛、重复取消幂等、取消后迟到 ACCEPT 被拒；
- **Q8** 取消×接收两种确定交错顺序 + 14 随机种子（随机延迟/顺序/中途重启），
  两种结局均出现且余额精确；ACCEPT 回包丢失 WAIT→重试入账；分区 WAIT 不超时
  退回，恢复后分别收敛到 RETURNED/RECEIVED；
- **Q9** 重启+断链下凭原移交单续办，reconcile 双侧 WAIT，恢复后取消/接收两条
  路径，配额网络无见证节点；
- **Q10** F1→F2→F3 链式移交（已取得额度+自有份额组单）并各自印制，B1/B2
  四桶精确终态合计等于上限；
- **Q11** 迟到/重复 OFFER/ACCEPT/DECISION/APPLY/批次全部幂等；
- **Q12** 8 种子混合浸泡：随机丢包、印机隔离探针、回包式重试、中途整体重启、
  44 印单全部结算且回执可重取、43 移交全部终局收敛、守恒恒真；
- **Q13** `PrintService` 入口表面与 `reopen_environment` 持久化冒烟；
- **Q14** 台账与印机**分别**独立重启（在同一运行网络上用磁盘重开的处理器替换）：
  印机重启后续批、台账重启后印单/四桶/在途移交延续，并可凭原单号结算与取消。

`tests/demo_quota.py` 是上述主线的中文叙事脚本（固定种子 `20261204/77/78/79`），
可独立运行并以断言保证结局。`./tests/run_all.sh` 共 7 层，全部通过约 1 分钟。
