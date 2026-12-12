# FG-TIDA 交付件逐条对表：21 件里我们沾边 6 件（2026-12-12）

> 上一份 ITU 首测测的是 SG17 **Q16/17（AI security）**。这一份测的是 **FG-TIDA 自己的交付件清单**——
> 权威来源：`SG17-TD295/PLEN`「Terms of Reference of the Focus Group on Trust and Identity for
> Humans and Agentic AI」（日内瓦 2026-06-01..10），**Annex A** 列了 21 个候选交付件。
> 工具：`python tools/fg_tida_coverage.py`。

## 一、结果

```
21 deliverable(s): 1 PASS, 5 PARTIAL, 15 GAP, 0 FAIL
```

| 组 | 条目 | 结果 |
|---|---|---|
| **A.1 Agentic AI digital identity**（8 条） | A.1.1–A.1.8 | 1 PASS（A.1.2 衰减规则）、2 PARTIAL（A.1.1 身份栈、A.1.8 开源 agent 缺口分析）、5 GAP |
| **A.2 Agentic AI trust framework**（7 条） | A.2.1–A.2.8（原文无 A.2.6） | 3 PARTIAL（A.2.1 参考框架、A.2.2 信任生命周期、A.2.7 控制平面架构）、4 GAP |
| **A.3 Human digital identity**（6 条） | A.3.1–A.3.6 | **6 GAP** |

## 二、这是比 Q16/17 更清醒的一张表

| 文档 | PASS | PARTIAL | GAP |
|---|---|---|---|
| SG17 Q16/17（AI security，13 条 study item） | 3 | 3 | 5 |
| **FG-TIDA Annex A（21 条交付件）** | **1** | **5** | **15** |

**同一套能力，对不同的 ITU 件得到很不一样的结果。** 原因不复杂：

- Q16/17 问得宽（"AI 安全要做什么"），我们的证据/授权/收据层自然能对上几条；
- **FG-TIDA 的清单有一半是"人的数字身份"**——钱包、跨境身份、行业规则手册、发展指标（A.3.1–A.3.6 全部 6 条）。**那不是我们的工作，我们一条都做不了。**

## 三、唯一一条 PASS 值得单独说

**A.1.2「委托件（delegation artefact）的属性分析」** —— PASS，不是因为我们写了分析，而是因为**我们能执行**他们想要的规则：

`tools/authority_compare.py` 直接执行 keel-permit 发布的衰减规则：

```
父 {read,write} / 子加 admin        → REFUSED  actions: child adds ['admin']
子有效期晚于父                        → REFUSED
子带注册表里没有的字段                → REFUSED  UNKNOWN FIELDS
v2：8 字段 exact + use_count 2≤3     → ATTENUATED
空的子记录                            → REFUSED  no field could be compared
```

**"分析"和"能被执行的规则"差了整整一层**——而 ITU 要的恰好是后者。

## 四、五条 PARTIAL 的边界（不越界）

| 条目 | 我们有 | 我们缺 |
|---|---|---|
| A.1.1 身份栈 | 证明（收据）+ 授权（护照） | **发现层（discovery）** |
| A.1.8 开源 agent 缺口分析 | 对**我们自己的六个仓**做过审计（18 条红、292 处编码缺陷） | 对**生态里别人的 agent** 没做过 |
| A.2.1 信任管理参考框架 | 技术侧可测量（13 套外部一致性） | **治理侧只有一份章程，外部成员 0** |
| A.2.2 信任生命周期 | 护照里有版本/评估/有效期/吊销 | **没有连续评估** |
| A.2.7 控制平面参考架构 | 运行时强制存在（VDS/alg/密钥类型绑定、请求字节绑定、detached） | **没有架构文档** |

## 五、战略判断

**FG-TIDA 不是我们该主推的地方。**

- 它的清单重心在**人的数字身份**（6/21 明确是 human identity，且是钱包/跨境/规则手册/统计这类需要成员国与央行层面参与的活）；
- 我们沾边的 6 条集中在 **A.1 的前半 + A.2 的技术侧**，而那部分内容 **Q16/17 的 Task 5 与 Task 8 也在要**，而且 Q16/17 的描述更贴我们的实现。

**结论：投 Q16/17（Task 5 审计/指标工具包、Task 8 控制平面），不投 FG-TIDA。**
这也纠正了我上一份报告里"下一步在 FG-TIDA"的暗示——**看过它的交付件清单后，那个暗示是错的**。

## 六、这次不是

1. **不是与 FG-TIDA 的任何交付**：Annex A 明说是"**可能**提出的交付件示例"，不是已立项的工作项；
2. **没有任何 ITU 方看过这份对表**；
3. **A.2.6 在原文中不存在**（编号跳号），我按原文跳过，没有自己补一条。

## 七、复跑

```bash
python tools/fg_tida_coverage.py
# 21 deliverable(s): 1 PASS, 5 PARTIAL, 15 GAP, 0 FAIL
```

原文已持久化：`reports/evidence/itu/fg-tida-tor.txt`（9 页 / 24,285 字符，取自 IETF 托管的 SG17 联络函附件 6）。哈希与来源见同目录 `manifest.json`。


---

## 八、补测：ToR 的 §4 才是正式交付件，Annex A 只是"示例"

我最初只映射了 Annex A。回头看 ToR 正文，**§4「Specific tasks and deliverables」才是 FG 承诺要做的 6 件**，
而 Annex A 开头写的是"examples of expanded and specific deliverables that **could be proposed**"——
**示例，不是承诺。** 补测 §4：

| 条目 | 判定 | 依据 |
|---|---|---|
| 4.1 用例与需求分析（跨行业） | **GAP** | 本线未产出行业用例分析 |
| 4.2 身份/信任/**agent 发现**/互操作架构 | PARTIAL | 运行时信任控制机制有；**发现与异构互操作没有** |
| 4.3 信任框架与生命周期（建立/评估/维持/吊销） | PARTIAL | 护照有建立、维持、吊销；**连续评估、人类监督、行为信号没有** |
| 4.4 **技术-政策与机器可读信任元数据**（用于自动信任决策） | PARTIAL | 我们**能执行**机器可读比较器与收据格式；缺"政策比较分析"那一半 |
| 4.5 指引、指标与标准化建议 | PARTIAL | 有指标与 13 套一致性；**没有指引文档与建议** |
| 4.6 协调活动（联络 SG/SDO/学界/产业） | **GAP** | 本线无任何联络活动 |

```
6 deliverable(s): 0 PASS, 4 PARTIAL, 2 GAP, 0 FAIL
```

## 九、一条比清单更强的理由：我们的那一层被**明确排除**

ToR §2 Scope 写着（照抄）：

> The following topics are **out of scope** for the Focus Group:
> - **Agentic AI protocols**
> - AI governance
> - Digital ID (and its content) as this is a National matter …

**"Agentic AI protocols" 被明确排除。** 而我们的东西——签名语句、收据、检查点、授权绑定——**正是协议层**。

所以"FG-TIDA 不是我们的主战场"这个判断，理由比我先前写的更强：

| 先前理由 | 更强的理由 |
|---|---|
| 21 件里 15 件是 GAP | 那 15 件里有的**根本不在它的范围**；而**我们在的那一层被它明文排除** |

**不是我们够不着它，是它把我们的那一层划到外面去了。** 这不是失败，是**分工**——协议层在 IETF SCITT / COSE，ITU 这边管的是身份体系与治理。这也解释了为什么 7.2（可验证证据）与 7.6（测试环境）能对上：那两条是**会议的观察**，不是这个 FG 的工作范围。

## 十、复跑

```bash
python tools/fg_tida_coverage.py
# Annex A : 21 deliverable(s): 1 PASS, 5 PARTIAL, 15 GAP
# Clause 4:  6 deliverable(s): 0 PASS, 4 PARTIAL, 2 GAP
```
