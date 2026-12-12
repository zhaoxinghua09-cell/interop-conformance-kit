# 对外一致性总档案（截至 2026-12-12 00:3x）

> 这一页替代此前分散的数字。**每一条都可一条命令复跑**；每一个"没做"都写在明处。
> 总入口：`python tools/compat_selfcheck.py`。**数字以你手上这个包为准**：跑到两个取数器后是 **9 pass / 3 pass-with-skips / 1 skipped**（缺 `scitt-cose` 那一行）；作者工作区另有 `.tmp-py`，所以是 10 pass / 0 skipped——**两个数都对，但只有前者在这个包里可复现**。

## 一、两个方向

| 方向 | 含义 | 结果 |
|---|---|---|
| **我们验他们** | 他们的官方向量 / 提交字节，跑我们的验证器 | **167 条：166 一致 / 0 不一致 / 1 未覆盖** |
| **他们验我们** | 我们签的收据，跑他们 PyPI 上的验证器 | **EdDSA 与 ES256 双通 + 篡改被拒** |

**第二个方向才是硬的**：一个"更宽松"的验证器可以让我们把第一个方向全部做绿（把校验写成 `return []`），却不可能让他们接受我们的字节。

## 二、十三个套件

| 套件 | 来源 | 数字 |
|---|---|---|
| RFC 8785 JCS | cyberphone 官方向量 | **6/6** |
| W3C VC 2.0 语法 | w3c 测试套件 | **90/90**（2026-12-12 上游 96 件；旧 45 件快照 40/40 留档） |
| SCITT CDDL | ietf-wg-scitt `signed_statement.cddl` | 合规 |
| COSE sign1 向量 | cose-wg `sign1-tests` | **9/9** + 9 条 COSE_Sign 跳过 |
| COSE EdDSA 族 | cose-wg `eddsa-examples` | 2 验 / 2 跳过 |
| Merkle 收据 | 自实现 + 自检 | **13 条自检** |
| 检查点与见证 | 自实现 + 自检 | 6 条自检 |
| 第三方 `v1` | scitt-cose | 7/8 + 1 未覆盖 |
| 第三方 `receipt-v1` | scitt-cose | **18/18** |
| 第三方 `statement-encoding` | scitt-cose | **51/51** |
| 第三方 `cll-receipt` | checkpointed-local-log | **90/90** |
| **他们验我们** | PyPI `scitt-cose` 0.6.0 | **ok=True（两族）** |
| Permit §2 字段 | keelapi/keel-permit | 他们 10/10；我们 **6/10** |

## 三、明确不适用（看过了，不是没看）

| 套件 | 为什么不适用 |
|---|---|
| `mmr` | Merkle **Mountain Range**，另一种数据结构 |
| `capsule-id` | 另一个产品的标识规则（其 JCS 部分与我们同源，但 ID 构造/链链接不在范围内） |
| `tamper-states` | 语句链与见证状态机的语义，我们没有该状态机 |
| CCF `vds=2` | 需要实现另一套 Merkle 结构；**唯一的"未覆盖"就来自它** |

## 四、这一夜真正学到的东西

### 六类让规则静默失效的 bug

| # | 现象 | 后果 |
|---|---|---|
| 1 | `cbor2` 解成 `frozendict`，我判断 `isinstance(x, dict)` | 四次让校验空转（alg 读不到、unprotected 校验跳过、嵌套不递归） |
| 2 | EC 公钥 `verify()` 漏传算法 | 整个 ES256 族"验证失败"，看起来像不兼容 |
| 3 | 参考字节兜底过宽 | 3 条 fail 向量被判 pass |
| 4 | `aad` 硬编码 `b""` | 发不出也验不了外部 AAD 收据 |
| 5 | 收据当原始字节嵌入 394 | CDDL 当场拒 |
| 6 | 手工下载的 `.cose` 被 cp1252→UTF-8 污染 | 281 字节变 329，**全程无报错** |

**共同点：没有一条是读标准能发现的。**

### 四条"规范没要求，我不该加"的严格

- 键排序（他们接受未排序）；
- `binding_request_hash` 无条件必需（deny 从不派发）；
- COSE 的 tag 18 必需（COSE 里可选，SCITT 才必需）；
- 把"空 map 的 protected"当成违规（他们向量自己就用 `h'A0'`）。

**规范没要求的严格，也是一种不符合。**

### 「394 编码冲突」这个说法是错的（2026-12-12 自查更正）

我先前写过：同一个收据放进 `394` 头，SCITT CDDL 要 `[+ Receipt]`、RFC 9942 图 1 要
`[+ bstr .cbor Receipt]`，**两份规范冲突**。

去核原文后，这个判断不成立：

| 文献 | 状态 | 394 的编码 |
|---|---|---|
| RFC 9942 §4.3 图 1 | **已发布** | `[+ bstr .cbor Receipt]` |
| RFC 9943 §6 图 3、§7 图 7 | **已发布** | `[+ bstr .cbor Receipt]` |
| draft-ietf-scitt-architecture-22 | **过期草案**（2025-10） | `[+ Receipt]` |

**RFC 9943 就是那份草案的已发布版本**（同名同作者，2026-06）。两份已发布 RFC 一致；我引用的是被取代的草案。

**结论：不存在规范冲突。** 我们两种编码都支持并在判定里标注用的是哪种——那是**宽容实现**，
价值仍然成立，但**不能再说成"发现了规范冲突"**。

真正站得住的、可对外提问的一条是别的：`scitt-cose` 的 `valid-ccf-vds2` 用了 `vds=2`，
而 RFC 9942 §8.2.2.1 与 IANA 注册表（2026-11-13 版）都只有 `0` 与 `1`，且 §4.3 的 MUST
要求验证方核对注册表——**守规矩的实现必须拒绝它，而向量期望通过**。详见
一封**尚未提交**的 issue 草稿（内容不进本包：未批不对外）。这里只记结论，不给读者一个拿不到的路径。

## 五、复跑

```bash
python tools/fetch_interop_vectors.py             # 一条命令取齐四套向量（按对方 SHA256SUMS 校验）
python tools/compat_selfcheck.py                  # 13 suites
python tools/merkle_receipt.py --selftest         # 13 条
python tools/checkpoint.py --selftest             # 6 条
python tools/interop_scitt_cose.py --fetch <dir>  # 下载+校验和+8 例
python tools/interop_receipt_v1.py <dir> --strict-detached   # 18
python tools/cbor_preferred.py --cases <cases.json>          # 51
python tools/interop_cll_receipt.py <vectors.json>           # 90
python tools/interop_bidirectional.py --deps .tmp-py         # 他们的验证器验我们的
```

## 六、不主张（随结果一起交付）

1. **不是任何机构的认证**；
2. **不是"符合 RFC 9942"**——它是该形状的子集，且有明示的未对齐项（detached 之外的 payload 处理、consistency receipt 的负控只测了错根）；
3. **只覆盖 RFC9162_SHA256 一种 VDS**、EdDSA 与 ES256 两个算法族；
4. **167 条里那 1 条未覆盖是真的未覆盖**，不是"差不多"；
5. **"被列进任何推荐目录"仍然做不到**：缺公网可达的实现、缺被对方接受、缺第三方承认。

## 七、这一夜最该记住的一句

**"我们能解析他们的信封"不等于"我们能裁决他们的用例"；"我们能裁决他们的用例"不等于"他们能接受我们的字节"。**

三层，每一层的证据强度不同。只有第三层不能被"更宽松的实现"伪造。

### 从零复现已经验证过

把四套数据目录整个删掉、用 `fetch_interop_vectors.py` 重取，再跑四套件，结果与原始数据**完全一致**：

| 套件 | 全新数据 |
|---|---|
| `v1` | 7 一致 / 0 不一致 / 1 未覆盖 |
| `receipt-v1` | **18/18** |
| `statement-encoding` | **51/51** |
| `cll-receipt` | **90/90** |

这一点值得单独记：**"我能跑出这个数字"和"别人能从零跑出这个数字"是两件事**，后者要求取数也是可复现的。
