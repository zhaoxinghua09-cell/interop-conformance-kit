# ITU 方向总档案（截至 2026-12-12 01:4x）

> ITU 此前**零实测**。现在覆盖**三份公开件**、**三个可复跑工具**、**68 个可判定单元**。
> 与 W3C/IETF 不同：ITU 发布的是**需求/清单/会议结论**，没有测试向量。
> 所以这里的判定是**覆盖**（PASS / PARTIAL / GAP），不是一致性；**跑不动的一律 GAP**。

## 一、三份件与数字

| 件 | 文档号 | 性质 | 单元 | 结果 |
|---|---|---|---|---|
| SG17 Q16/17「AI security」 | [q16_17-en.pdf](https://www.itu.int/en/ITU-T/studygroups/2025-2028/17/Documents/qtext/q16_17-en.pdf) | 研究问题 | 13 条 study item（已判定 11 条；Q3/Q7 未映射，见下） | **3 PASS / 3 PARTIAL / 5 GAP** |
| FG-TIDA Terms of Reference | `SG17-TD295/PLEN` | 范围 + 交付件 | Annex A 21 条 + §4 6 条 | **1 / 5 / 15** 与 **0 / 4 / 2** |
| SG17 Workshop 报告 | `SG17-TD261/PLEN` | 会议 Key findings | 36 条（9 段） | **2 PASS / 14 PARTIAL / 20 GAP** |

**合计 74 个单元：6 PASS / 26 PARTIAL / 42 GAP，0 FAIL。**

（2026-12-12 更正：原写 74 单元 / 22 / 40 —— 68 是 11+21+36，漏了 FG-TIDA §4 的 6 条；分项相加应为 74，PARTIAL 与 GAP 也同样漏算。由独立评审指出，此处按分项逐项重算。）

```
python tools/itu_q16_coverage.py        # 11 study item(s)
python tools/fg_tida_coverage.py        # Annex A 21 + clause 4 6
python tools/itu_workshop_coverage.py   # 36 finding(s)
```

## 二、最重要的一个发现：我们的那一层被 FG-TIDA **明文排除**

FG-TIDA ToR §2 Scope 原文：

> The following topics are **out of scope**: **Agentic AI protocols** / AI governance / Digital ID (…National matter…)

而我们做的是**协议层**：签名语句、COSE 收据、检查点、请求字节绑定。

**所以"对不上 FG-TIDA"不是能力问题，是分工。** 协议层在 IETF（SCITT / COSE），ITU 这边管身份体系、治理与人的数字身份。

这一条比任何清单数字都重要：**清单会变，范围声明不会。**

## 三、越贴近"此刻真实缺口"，命中越高

| 由远及近 | 命中率 |
|---|---|
| Q16/17（宽泛研究问题） | 3/11 = 27% |
| FG-TIDA Annex A（候选交付件示例） | 1/21 = 5% |
| FG-TIDA §4（正式承诺） | 0/6 = 0%（但 4 条 PARTIAL） |
| **Workshop Key findings（会议认为缺什么）** | **2/36 PASS、16/36 有东西** |

Workshop 第一条关键句：

> …responsibility must remain with human or organizational actors, supported by **traceability,
> delegation records and verifiable evidence of identity, authority and execution**

**这三件正是我们建好的**（收据 + 请求绑定 + 检查点，13 条自检）。
第六句要的"**共享协作与测试环境**"也正是我们做的 13 套件 + 一条命令取齐 + 双向互验。

## 四、我们自己犯的三次错（都在这条线上）

| # | 错 | 后果 | 修法 |
|---|---|---|---|
| 1 | 把所有参数都做了路径拼接 | `--selftest` 变 `ROOT\--selftest`，三条命令 exit 2，**看起来像能力缺失** | 只拼脚本路径 |
| 2 | 把"--help 能跑"记成 PASS | 证明工具存在，不证明要求被满足 | 降为 **PARTIAL**，并新增 PARTIAL 级 |
| 3 | workshop 只引 6/36 条就报"0 GAP" | **半份文档报出全份结论** | 全文重做，工具打印 `36 bullets (agree: True)` |

**第 3 条最危险：覆盖统计里最隐蔽的作弊不是改判定，是选样本。**

## 五、如果要有实际动作，只有一条路

Q16/17 的 **Task 5**（审计/测试/监控框架，含可据以评估的指标与工具包）与 **Task 8**（agentic AI 安全控制平面：动态授权、策略执行、信任治理）是唯一与我们直接重合的两条。

**但参与需要 SG17 的成员/贡献者身份路径**——这不是写代码能解决的。在拿到之前，本线能做的只有：把这三份对表作为**对话材料**，不是投稿。

## 六、不主张（随结果交付）

1. **不是与任何 ITU-T 建议书的一致性**——Q16/17 是研究问题，FG-TIDA 的 Annex A 是"可能提出的示例"；
2. **没有任何 ITU 方看过这三份对表**；
3. **只覆盖三份公开件**：SG17 还有 Q1–Q15、Q17+，FG-TIDA 的实际产出文档（非 ToR）、以及 ITU-T 建议书本身，都没测；
4. **42 个 GAP 是真的 GAP**，不是"暂时没数字"；
5. 三份件只存了**抽取文本**（`reports/evidence/itu/`，含 sha256 与来源 URL），PDF 本身没有归档。

## 七、一句话

**W3C/IETF 那边我们做到了"严格符合"（167 条向量 + 双向互验）；ITU 这边我们只做到了"诚实的覆盖对表"。**
这两件事不能混着说——一个是**通过**，一个是**对表**。

## 更正（2026-12-12，四评审者）

- **Q3（lifecycle security）与 Q7（AI integrity + PII 框架）从未判定**：工具里没有这两行，既不是 PASS 也不是 GAP。所以「13 条每条挂一个命令」不成立，实为 **11 条已判定**。
- 因此 74 = 11 + 21 + 6 + 36 是「已判定单元」的总数；若把 Q3/Q7 记为 GAP，应为 **76 / 6-26-44**。
- 本条由 G1/G4 两位全新上下文评审者独立指出，我原先把 68 改成 74 时没有发现缺行。
