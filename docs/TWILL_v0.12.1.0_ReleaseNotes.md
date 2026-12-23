# TWILL v0.12.1.0 Release Notes

**发布日期**: 2026-12-23 · **类型**: MINOR（**KAT 不变**）· **基线**: v0.12.0.0

## 变更
- **P8** 位打包 P 层：`_permute_ct` / `_permute_batch` 用 128 行 × 2 uint64 的位矩阵 + `np.bitwise_count`；
  `dyn_ctx` 预打包每轮 `MDS_FWD·Q_r` 位矩阵（键 `PF` / `PBK`），去掉 oblivious gather。
  静态路径（`dc=None`）用 `_PACK_FWD` / `_PACK_BWD`。
- **P9** `derive_pbox` 流惰性生成：原每轮固定 256 个 SHA256，现按需（平均 ~7 个）。
- **P11** 清理：删 `encrypt_blocks_batch` 死代码；修 `BATCH_BLOCKS` 注释；修 `t02` 的 dyn_ctx 冷派生计时。

## 实测
| 项 | v0.12.0.0 | v0.12.1.0 |
|---|---|---|
| `_permute_ct` 正向 | 73.8 µs | **22.7 µs**（3.2×）|
| `_permute_ct` 逆向 | ~77 µs | **25.8 µs** |
| `derive_pbox`（17 轮） | 6.72 ms | **1.76 ms** |
| `dyn_ctx` 冷派生 | 20.7 ms | **14.6 ms** |

KAT 与 v0.12.0.0 逐字节一致；逐位等价验证通过。
