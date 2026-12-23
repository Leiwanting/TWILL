# TWILL v0.12.0.0 Release Notes

**发布日期**: 2026-12-23
**版本类型**: **MAJOR**（KAT 不兼容 — 全部 6 组向量重固化）
**基线**: v0.11.9.0

---

## 1. 摘要

v0.12.0.0 落地 `docs/UPGRADE_OPTIONS.md` 中选定的 **7 项**：

| 项 | 内容 | 是否改 KAT |
|---|---|---|
| **B** | 动态盒参数与轮密钥解耦（HMAC-SHA256 密钥化派生）| ✅ |
| **A2** | 轮密钥取 `W[0..3] XOR W[4..7]` 全 256-bit 折叠 | ✅ |
| **C** | 密钥编排 `sub_word32` 恒时化 | ✅ |
| **F1** | 掩码路径 P 层 oblivious gather | ✅ |
| **F2** | 掩码路径 RNG 默认 `secrets.SystemRandom()` | 否 |
| **E1** | 末 3 轮冗余重算故障检测（`FaultDetected`）| 否 |
| **L1** | 批量加密走 BLAS（`encrypt_blocks_batch`，B=64）| 否 |

**D3 跳过**：`dyn_ctx` 的 `lru_cache` 预热只把泄漏时刻前移、不消除，
且该时间面在真实部署（密钥通常只派生一次）几乎不可利用。

**C 不加开关**：未新增第 5 个全局开关（现有 `INITIAL_P` / `DYN_MODE` /
`CT_TABLE_DEFAULT` / `CT_PERMUTE_DEFAULT` 四个保持不变），直接改默认路径。

---

## 2. 破坏性变更（MAJOR）

**全部 KAT 向量改变。** v0.11.x 的 `twill_kat.txt` 与 v0.12.0.0 不可互比，
任何持久化密文 / 测试向量 / 交叉实现需按新 `docs/twill_kat.txt` 重算。

| 向量 | v0.11.9.0 | v0.12.0.0 |
|---|---|---|
| 分组 K=0 | `4631A1A2C2EF9E038601B998006D64E2` | `3B3645299C5F7FBFFF53A768E61C3F5B` |
| 分组 K=0123… | `0D58F23DE498B89D42CACADB9C200970` | `26FBC35D5AA28CFB716C88969C5515C7` |
| 分组 K=FFFF… | `91FD459B6E29D9EBFB4DA5E2B1C118FB` | `FCFE0B7EC8A2A0ACFB182DDBDC9763DC` |
| 分组 K=CAFE… | `668568D12AF9B891078771DF75EC7D1E` | `A68555274C4A77C17A88624E251AEAFF` |
| CTR keystream | `2C6CB98018496924E61390F4851BB7C657441908E5AC2DF3D4F2C9A8DB9B04DD` | `C04E494BD4314DA22EF4158791BC3F48BC61AC3C259BB8B18132BBB5C8835E09` |
| CTR apply | `2C6DBB831C4C6F23EE1A9AFF8916B9C947550B1BF1B93BE4CCEBD3B3C7861AC2` | `C04F4B48D0344BA526FD1F8C9DB13147AC70BE2F318EAEA6992BA1AED49E4016` |
| AEAD sealed | `7E9B906BC98D4F775CE87AA2C226E74797B5DF99B1CF3820AA35DA0BD57F42305299B8BCE7BF023674FDA1C3235BEF5F` | `79FBB3BE512A4C624206E3B465C0317D957E117EEEFD23B50F508BB494E07CEC5299B8BCE7BF023674FDA1C3235BEF5F` |

旧值见 git 历史（`git show v0.11.9.0:docs/twill_kat.txt`）。
权威向量：`docs/twill_kat.txt`；`python twill.py --kat` 与之 diff 为空。

**AEAD 接口 / 分组长度 / 轮数 / 非线性质（DDT4/LAT16）/ 分支数 17 均未变。**

---

## 3. 变更明细

### B — 动态盒参数与轮密钥解耦

- 之前：`z = rk[r-1] || rk[r] || SHA256(rk[r-1] || rk[r])`，恢复盒表即可反解轮密钥字节。
- 现在：
  ```
  prk = HMAC-SHA256(key = b"TWILL-DYN-v1", msg = head)
  z[r] = SHA256(prk || b"TWILL-DYN" || r || 0) || SHA256(prk || b"TWILL-DYN" || r || 1)   # 64 B
  ```
  （`head = rk[r-1] || rk[r]`，`base = t*20`，仍取 `z[0..9]` / `z[20..29]`）
- **实测**：
  - 盒表反解 → 轮密钥字节匹配 **0/2**（修复前 **2/2**）
  - 反解出 9 字节，但无法映射回任何轮密钥字节
  - DDT4/LAT16 96 张、128 张盒互异、32 张双射不变

### A2 — 轮密钥 256-bit 折叠

- `key_schedule` 末尾追加 `rk[r] = W[0..3] XOR W[4..7]`（4 个 32-bit 字折叠）。
- **实测**（t05 差分统计，rk[0]）：

| 指标 | v0.11.9.0 | v0.12.0.0 | 理想 |
|---|---|---|---|
| 差分汉明重量 均值 / min | 40.81 / 16 | **63.22 / 47** | 64 |
| 差分活跃字节 均值 / min | 11.79 / 8 | **15.91 / 14** | 16 |

- rk[1] 汉明重量均值 63.64；2 轮窗口活跃字节 ≥17 PASS。

### C — 密钥编排恒时化

- `sub_word32` 改为全表扫描 + 恒等选择（`_SW32_T0/T1/_SW32_SEL`，
  掩码形状恒为 `(4,256)`），无秘密索引查表。
- **实测**：5000 组等价；`key_schedule` 1.10 ms → **18.33 ms（16.6×）**（每密钥一次，不在数据路径）。

### F1 / F2 — 掩码路径加固

- F1：`encrypt_block_masked` 的 P 层改用 oblivious gather
  （`eq = (pb_arr[:,None] == _CT_IDX16[None,:])`），消除该路径的 128 KiB 秘密索引残留。
- F2：`rng` 默认改为 `secrets.SystemRandom()`（原 `random.Random(secrets.randbits(64))`）。
- **实测**：ISW d=1/d=2 逐块等价；默认 RNG 下逐块等价。

### E1 — 末 3 轮冗余重算故障检测

- `encrypt_block` 保存 `x_{R-2}`，末尾重算 **R-2 / R-1 / R 三轮** 并与原结果比对；
  不一致抛 `FaultDetected`。
- `FAULT_CHECK_DEFAULT = True`；`encrypt_block(..., fault_check=None)` 跟随该常量。
- **实测**：
  - R=15 / R=16 / R=14 注入：各 **200/200 检出**
  - R=13 注入：0/200（覆盖范围即最后 3 轮，符合设计）
  - 200 组零误报
  - 代价：**1.149×**（同次微基准；t02 默认整块 8.16 KiB/s）

### L1 — 批量加密（numpy BLAS）

- 新增 `_sub_bytes_batch` / `_permute_batch`（`tensordot` 走 BLAS）/
  `encrypt_blocks_batch(blocks, master, rk=None, dc=None, fault_check=False)`。
- 接入 `_ctr_stream` 与 `_siv_stream` 默认分支（`BATCH_BLOCKS = 64`）。
- **实测**：
  - 105 组逐块等价
  - B=64 时 **2.8~4.0×**（批量 26~36 KiB/s；多次测量随负载波动，t09 单次 1.29× 为异常低值）
  - `seal` 64 KiB：**42.97 KiB/s**（`t02_perf.txt`；v0.11.9.0 17.78 KiB/s）

---

## 4. 性能

| 路径 | v0.11.9.0 | v0.12.0.0 |
|---|---|---|
| `encrypt_block`（fault_check=False）| 9.48 KiB/s | 8.96~9.6 KiB/s（多次测量）|
| `encrypt_block`（默认，含 3 轮冗余）| 9.48 KiB/s | 8.16 KiB/s（t02）|
| `seal` 64 KiB（默认路径）| 17.78 KiB/s | **42.97 KiB/s（t02；2.42×）** |

- 单块变慢来自 E1 的 1.149×（冗余）与恒时化改动；批量路径用 BLAS 补回并超过。
- 密钥编排：1.10 → 18.33 ms（C 恒时化，每密钥一次）。

---

## 5. 兼容性

| 项 | 状态 |
|---|---|
| KAT（分组 / CTR / AEAD）| ❌ **全部不兼容**（MAJOR）|
| 分组 / 密钥 / 轮数 / 域 / SBox 参数 | ✅ 未变 |
| `seal` / `open_` / `ctr_apply` / `derive` 签名 | ✅ 未变 |
| `encrypt_block` 新增 `fault_check` 参数（默认 `None`）| ⚠️ 追加，向后兼容 |
| 新增 `encrypt_blocks_batch` / `FaultDetected` / `BATCH_BLOCKS` / `FAULT_CHECK_DEFAULT` | ➕ 追加 |
| 全局开关数量 | 4 个，未新增 |

---

## 6. 已知问题（未变项）

- 故障注入：E1 只覆盖最后 3 轮；更早轮次注入不检出（设计如此，见 `t07`）。
- `open_` 的 tag 比较：未验证恒时（8 次重复显著 3/8）。
- 真实功耗 / EM / cache 行级：未完整恢复，未测得。
- 16 轮全空间特征簇带符号和：仍为唯一硬路径缺口。

---

## 7. 验证

- `tools/t01_correctness.py`：45 PASS（已更新至新 KAT）
- `tools/t09_verify_v012.py`：v0.12.0.0 专项验证全部 PASS（`docs/t09_verify_v012.txt`）
- `tools/t05_extra.py`：rk[0] 差分统计 PASS
- 全量自检：`exit=0`，0 FAIL
- 包内自检：`twill_session` / `twill_persist` / `twill_persist2` / `twill_multinode` 0 FAIL

---

## 8. 文件清单

- 代码：`src/twill.py`
- KAT：`docs/twill_kat.txt`
- 验证：`tools/t09_verify_v012.py`、`docs/t09_verify_v012.txt`、`tools/t01_correctness.py`、`docs/t01_correctness.txt`
- 文档：`docs/TWILL_v0.12.0.0_ReleaseNotes.md`（本文件）、`docs/CHANGELOG.md`、`SECURITY.md`、`docs/UPGRADE_OPTIONS.md`、`README.md`、`AUTHORS`
