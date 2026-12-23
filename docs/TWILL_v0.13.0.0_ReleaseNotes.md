# TWILL v0.13.0.0 Release Notes

**发布日期**: 2026-12-23 · **类型**: **MAJOR（KAT 全部重固化）** · **基线**: v0.12.0.0（含 v0.12.1.0 性能项）

## 1. 摘要

| 项 | 内容 | KAT |
|---|---|---|
| **P1** | 动态 PBox 拉丁方 576 选一（原固定循环方） | ✅ |
| **P3** | MDS 之后加密钥派生后置换 R_r | ✅ |
| **P4** | PBox / R 派生改吃 S 盒同一个单向 prk | ✅ |
| **P8** | 位打包 P 层（`np.bitwise_count`）+ Q_r 折进每轮 MDS 位矩阵 | 否 |
| **P9** | `derive_pbox` 流惰性生成 | 否 |
| **P11** | 清理死代码 / 注释 / t02 计时修复 | 否 |

## 2. 破坏性变更

全部 KAT 向量改变：

| 向量 | v0.12.x | v0.13.0.0 |
|---|---|---|
| 分组 K=0 | `3B3645299C5F7FBFFF53A768E61C3F5B` | `16C3D940AB8804779C9BAD77AEB1EAB8` |
| 分组 K=0123… | `26FBC35D5AA28CFB716C88969C5515C7` | `CCD74C8A13B1907279550A98EC48631C` |
| 分组 K=FFFF… | `FCFE0B7EC8A2A0ACFB182DDBDC9763DC` | `AAFC9E1309472F3065F69E8DC205A0CD` |
| 分组 K=CAFE… | `A68555274C4A77C17A88624E251AEAFF` | `335BF14EBD9963BD1B0BA566D6AF98D9` |
| CTR keystream | `C04E494B…8835E09` | `878D4B919D5C9C8DD9383E06A676F1B4020975D8D5952E41EC1F01E868015DE6` |
| CTR apply | `C04F4B48…E4016` | `878C499299599A8AD131340DAA7BFFBB121867CBC1803856F4061BF3741C43F9` |
| AEAD sealed | `79FBB3BE…4230` + tag | `765E568473A63C174EAD249AFA3329D5A60E35EA13CDE48BB694C7208395BD7E5299B8BCE7BF023674FDA1C3235BEF5F` |

AEAD tag 不变（HMAC 侧不变）。

## 3. 变更明细

### P1 — 拉丁方随机化

- 旧：`L[c][col] = (c+col) % 4` 固定循环拉丁方 ⇒ 全部密钥/轮次的 PBox 满足
  「源行 ≡ 目标列 + 源列 (mod 4)」，族仅 **20,736 个（2^14.34）**。
- 新：`_LATIN4` 列全部 **576** 个 4 阶拉丁方，流前 2 字节选一。
  族上限 576× ≈ **2^23.5**；固定行关系消失。
- 列完备由拉丁方性质自动满足；仍筛「单 16-循环」并逐轮去重。

### P3 — 后置换 R_r

- `derive_postperm(prk, r)`：流 `SHA256(prk || "TWILL-P2-R" || r || ctr)`，15 字节 Fisher–Yates，
  去重且拒绝恒等。
- 线性层：`P_r = R_r · MDS_FWD · Q_r`（逆向 `Q_r⁻¹ · MDS_BWD · R_r⁻¹`）；
  `dyn_ctx` 新增 `RP` / `RPI`。
- 分支数 17 不变（置换不改变字节重量）。

### P4 — 派生解耦

- `prk = HMAC-SHA256(key="TWILL-DYN-v1", msg=head)`（与 S 盒同根，单向）；PBox 与 R 的流均从 `prk` 出发，不再直接 HMAC 吃 rk 字节。

### P8 / P9（来自 v0.12.1.0）

- P8：`dyn_ctx` 预打包每轮 128 行 × 2 uint64 的 `MDS[R[i]][PBI[p]]`（`PF` / `PBK`）；
  `_permute_ct` / `_permute_batch` 用 `np.bitwise_count` 做 GF(2) 乘，去 gather。
- P9：`derive_pbox` 流惰性生成（平均 ~7 个 SHA256，原固定 256 个）。
- 同步：位切片 `_bs_permute`、掩码 `P()` 都加了后置换 R。

## 4. 性能

| 项 | v0.12.0.0 | v0.13.0.0 |
|---|---|---|
| `_permute_ct`（正） | 73.8 µs | **22.7 µs** |
| `_permute_ct`（逆） | ~77 µs | **25.8 µs** |
| `derive_pbox`（17 轮） | 6.72 ms | **1.76 ms** |
| `dyn_ctx` 冷派生 | 20.7 ms | **12.0 ms**（t02）|
| `encrypt_block`（默认）| — | 16.99 KiB/s（t02）|
| `seal` 64 KiB | 42.97 KiB/s | **165.59 KiB/s**（t02）；t09 164.53 |

## 5. 验证

- `tools/t01_correctness.py`：45/45 PASS（含三后端等价：恒时查表 / bitsliced / ISW d=1,d=2）
- `tools/t09_verify_v012.py`：28/28 PASS（含批量等价、seal 64 KiB 吞吐）
- `python3 twill.py --kat` 与 `docs/twill_kat.txt` diff 为空
