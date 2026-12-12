# COSE sign1 官方向量：9/9 + 1，以及一条他们自己的不一致（2026-12-11）

> 数据源：[cose-wg/Examples](https://github.com/cose-wg/Examples) 的 `sign1-tests/`（9 条：3 pass + 6 fail；无 fail-05）与 `eddsa-examples/`（4 条）。
> 工具：`tools/cose_sign1_check.py`、`tools/cose_eddsa_check.py`。
> 总入口：`python tools/compat_selfcheck.py` → **6 suite(s) run, 0 failed, 0 skipped**。

## 一、结果

| 向量集 | 结果 |
|---|---|
| `sign1-tests`（**9** 条：3 pass + 6 fail；无 fail-05） | **9/9 判定与标签一致** |
| `sign-tests` 内 1 条 Sign1 结构 | 判定与标签一致（合计 10 条被裁决） |
| `sign-tests` 内 9 条 COSE_Sign（tag 98 / 签名数组） | **跳过**——不是 Sign1，不裁决 |
| `eddsa-examples`（Ed25519 + Ed448） | **2/2 签名通过，且 Sig_structure 与参考逐字节一致** |
| 结构性解码 | **13/13** 官方信封全部解开 |

判定不是"签名对不对"一件事，而是三层：**tag 合法、alg 已实现、签名在"这份信封的字节"上成立**。

## 二、这轮补上的能力：ECDSA P-256

此前我们只实现 EdDSA，10 条 sign1 向量里 **7 条是 ES256**，全都不可裁决。补上后：

- JWK（`kty=EC, crv=P-256, x, y` base64url）→ `EllipticCurvePublicNumbers`；
- COSE 的 64 字节 `r||s` → DER（`encode_dss_signature`）；
- 验签必须显式传算法：`pub.verify(sig, msg, ECDSA(SHA256()))`。

**兼容性从"2/10 可裁决"变成"9/9 上游向量全部可裁决，另加 1 条 sign-tests 内的 Sign1 也判对"。**
（初版写的是 10/10 —— 那 10 条里有一份是同一文件的两份副本；本条修正在 §八 之后补记，原引用指向的「§九」并不存在。）

## 三、我自己在这轮踩的四个坑（全部由他们的向量暴露）

| # | 坑 | 症状 | 教训 |
|---|---|---|---|
| 1 | EC 公钥 `verify()` 少传签名算法 | 所有 P-256 向量都"验证失败"，看起来像算法不匹配 | 库报"验签失败"未必是签名错，可能是调用方式错 |
| 2 | `cbor2` 把 map 解成 **`frozendict`** | `isinstance(x, dict)` 为假 → `alg None` → 通过的向量被判"不支持" | 今天第二次栽在同一个类型判断上 |
| 3 | 用参考 `ToBeSign_hex` 兜底过宽 | `sign-fail-02/06/07` 被判 **pass**——签名在原字节上有效，但信封里的 protected/payload 已被改 | 兜底必须校验"参考字节描述的是这份信封"：`parts[1]==protected and parts[3]==payload` |
| 4 | 强制要求 CBOR tag 18 | `sign-pass-03` 不带 tag 却被官方判 pass | COSE 里 tag 是可选的；**SCITT 才要求 tag 18**——两条规则应分属两个工具（现已如此） |

## 四、一条他们的不一致（值得报给 WG）

`sign-pass-01`（"Redo protected"）：

```
信封 protected 字段 : a0          （1 字节，空 CBOR map）
参考 ToBeSign_hex   : 84 6A "Signature1" 40 40 …   （protected = 空 bstr ''）
```

RFC 9052 §3 说：没有 protected 属性时，该字段应是**零长 bstr**。所以：

- 若信封对，参考字节错（多写了 `a0`）；
- 若参考字节对，信封错（应为 `h''` 而不是 `h'A0'`）。

两者必有一错。我们当前的处理是**把空 map 视作空 bstr**并显式记录这条分歧，而不是悄悄抹平。

**这条正好是"兼容性"最真实的一面**：当官方向量自身需要一个宽容解释时，"严格实现"与"能通过"会冲突，而正确做法是把冲突写出来，让人决定。

## 五、还没覆盖的

| 项 | 状态 |
|---|---|
| ES384 / ES512 / PS256 / RS256 | 未实现（官方仓有 `ecdsa-examples`、`rsa-pss-examples` 等，可继续补） |
| `sign-tests`（COSE_Sign，不是 Sign1） | 未测，结构不同 |
| `countersign` / `countersign1` | 未测，属"对签名再签名" |
| 外部 AAD 的**通用**支持 | 只在"参考 ToBeSign 描述本信封"时启用；我们的 `scitt_lite.sign` 尚不支持传入 AAD |

## 六、可复核

```bash
python tools/cose_sign1_check.py .tmp-cose     # 10 vector(s), 0 mismatched
python tools/cose_eddsa_check.py .tmp-cose     # 4 file(s), 0 failed
python tools/compat_selfcheck.py               # 6 suites, 0 failed
```


---

## 七、补上外部 AAD（此前的能力缺口）

他们的 `sign-pass-02`（"External"）签的是**非空 external AAD**。我们原来把 aad 硬编码成 `b""`，于是这类信封永远验不过——更关键的是**我们自己也发不出这种信封**。

现在 `scitt_lite.py` 的 `sign`/`verify` 都接受 `--aad <hex>`，实测：

| 用例 | 结果 |
|---|---|
| 带正确 AAD 签 + 带正确 AAD 验 | **VALID** |
| 不带 AAD 去验 | **INVALID**（`InvalidSignature`） |
| AAD 错一位（`…6699` → `…6698`） | **INVALID** |
| 带 AAD 的信封对照 SCITT CDDL | 仍 **CONFORMS** |

第二、三条是这组的要害：**AAD 不是附加说明，它进签名**。错一位就全废，这正是它存在的意义。

## 八、当前总账

`python tools/compat_selfcheck.py` → **6 suite(s) run, 0 failed, 0 skipped**：

| suite | 数字 |
|---|---|
| RFC 8785 JCS | 6/6 |
| W3C VC 2.0 语法 | 40/40 |
| SCITT CDDL | 合规 |
| COSE sign1 向量 | 9/9 上游 + 1 |
| COSE EdDSA 族 | 2/2 |
| Permit §2 字段 | 他们在例 10/10 |
