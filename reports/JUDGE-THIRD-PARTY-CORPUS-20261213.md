# 用这套工具判"别人的"语料（walkthrough）

目的：证明这套工具的价值不在"判自己"，而在**判别人公开的产物**——而且判完留下可复算的数字。

不主张：不主张任何一方认可我们；不主张我们通过了它们的认证；下面每个数字都来自命令输出，不是结论。

## 1. 先证明工具本身没坏（30 秒）

```bash
python tools/compat_selfcheck.py
```

读那一行 `N suite(s): X pass, Y pass-with-skips, Z blocked, W inconclusive, F failed`。
`pass-with-skips` 不是通过：它表示该套件有一部分向量没取到，看 note 列写明缺什么。
`BLOCKED` / `INCONCLUSIVE` 同样不是通过。

## 2. 取别人发布的向量（带校验和）

```bash
python tools/fetch_interop_vectors.py --check     # 只看现状
python tools/fetch_interop_vectors.py             # 现取
```

对方仓里的 `SHA256SUMS` 会逐文件核对；**任何一个文件哈希不符就拒绝裁决**，因为把被污染的向量判成 PASS 比不判更糟。

## 3. 判三类第三方产物

| 命令 | 判什么 | 读法 |
|---|---|---|
| `python tools/interop_scitt_cose.py` | 别人提交的 SCITT/COSE 收据 | `一致 / 不一致 / 未覆盖` 三分；`未覆盖` 要读原因（例：`vds=2` 不在 IANA 注册表） |
| `python tools/interop_receipt_v1.py --strict-detached` | 他们的 `receipt-v1`（收据必须 detached） | 18/18 是严格模式下的口径；不加 `--strict-detached` 是 RFC 的宽容口径 |
| `python tools/interop_cll_receipt.py` | checkpointed-local-log 的收据 | 含 size/index 同时核对的成员 |

三条都能离线跑；需要网络时只有第 2 步。

## 4. 判"别人"和"判自己"的区别（这一节是重点）

- 判自己：向量与我们同源，通过只说明自洽；
- 判别人：向量来自对方仓、按对方 `SHA256SUMS` 校验、按对方的 profile 判；
- **反向互验**（`tools/interop_bidirectional.py`）更进一步：用 PyPI 上的 `scitt-cose` 验**我们签的**收据——这是唯一不能被"宽松验证器"伪造的方向。

## 5. 判完要留什么

- 命令、提交号、向量版本、逐例判定、以及**明确不主张清单**；
- 需要可校验回执时用 `tools/run_and_record.py`（`--rail independent` 需要真外部人，作者自己跑只能记 `author`）。

## 6. 这套东西不能证明什么

- 不能证明我们"符合"任何标准；
- 不能证明对方认可我们；
- 不能把"我们判得严"变成"我们判得对"——判得对不对，要由外部复跑和公开日志来证明。
