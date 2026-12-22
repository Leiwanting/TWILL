# TWILL v0.11.2 · Release Notes

交付：`TWILL_v0.11.2_Release.zip` 与 `TWILL_v0.11.2_Release.7z`（内容逐字节一致）。
按用户最终序号执行 **A → D**，**B（轮相关动态 PBox）撤销不做**，P 层保持静态。

---

## 1. 执行顺序与内容

### Step A · 折叠融合（先做）
把静态字节 PBox 折进 16×16 MDS 系数排列，运行时不再有独立 `PBOX_INV` 索引层：

```
正向  out[i] = XOR_j MDS_FWD[i][j] · in[j]，  MDS_FWD[i][j] = MDS[i][PBOX[j]]
逆向  out[i] = XOR_j MDS_BWD[i][j] · in[j]，  MDS_BWD[i][j] = MDS_INV[PBOX[i]][j]
```

- Python 侧 `permute()` 改为直接按折叠乘表求和；C 侧 `lin_fwd/lin_inv` 同构改写
- `twill_gen_headers.py` 同时发出 `MDS_FWD` / `MDS_BWD`（各 256 项），
  旧 `MDS`/`MDS_INV`/`PBOX`/`PBOX_INV` 保留在 `twill_ref.h` 供 LEGACY 实现编译
- **A 单独验证**：200 组状态逐字节等价、200 组 P⁻¹∘P 往返、`python twill.py --kat` 与 v0.11.1 **diff 为空**（KAT 不变）
- 查表次数/块 272 → 256（**−5.9% 索引开销**），乘表体积 128 KiB 不变

### Step D · Cauchy 参数重选（后做）
`X={0..15}` 不变，`Y` 从 `{16..31}` 换成 6000 组采样中 bit 级 XOR 门数最低的一组：

```
Y16 = [116, 163, 91, 84, 58, 28, 148, 86, 195, 55, 183, 95, 173, 154, 73, 147]
```

- 与 X 无交集，Cauchy 构造保证任意方阵子式非零；14400 个 2×2 子式实测全非奇异
- **门数**：基线 8416(正) + 8288(逆) = 16704 → **7992 + 8069 = 16061**（−643 / **−3.85%**）
  正向单看 8416 → 7992（−424 / −5.04%）；收益落在未来的掩码/恒时实现
- **KAT 必变、已全量重固化**（`twill_ref.h`/`twill_kat.h`/`twill_kat.txt` 与两端同步）

### 撤销 B
轮相关动态 PBox **不落地**。当时给出过 4 个候选量化（`twill_pbox_options.py`、
`TWILL_PBox四选项量化.txt`，0 项 FAIL），用户最终只选 A+D。
C（位级 PBox）本来就是负收益选项，D 之外的结构面维持 v0.11.1 状态。

## 2. 数值（全部与 v0.11.1 相同，符合「数值已到顶」的判断）

| 项 | v0.11.2 |
|---|---|
| 分支数 | **17**（16 字节状态理论顶） |
| R1 / R2 活跃盒 | **16 / 16**，2 轮窗口 ≥17 |
| 积分 | R=1 全 16 字节平衡、**R=2 消失** |
| 动态盒（optimal 模式） | DDT 4 / LAT 16，逐轮逐密钥互异 |
| 16 轮单 trail（MILP gap=0） | 线性 **2^-816** / 差分 **2^-816**，活跃盒 136 |
| 雪崩 | 64.183/128 |
| C 端 CTR | 约 4.8~4.9 MiB/s（折叠索引收益落在测量噪声内，不宣称提速） |

口径边界不变：单 trail 是**必要条件**，完整特征簇带符号和（盒级 MILP / 符号 SAT）未精解；
D 的门数收益只在未来掩码实现兑现，当前查表实现吞吐无显著变化。

## 3. 全链路状态

包内解压实测：

- `make` / `make check`：零警告、C 端 20 项 KAT + 失败向量 + FIPS/RFC 标准向量 **0 失败**
- `python twill.py --kat` 与 `twill_kat.txt` **diff 为空**
- `twill_tests.py` 34 条 / `twill_deep_tests.py` 深度回归（含 J 节）/ `twill_v11_analysis.py` **全 0 失败**
- Python/C **300 组随机批量对拍** 0 不一致
- 会话层、持久化、多机、审计自检全部 0 失败
- 四份简介仍逐字节等于 v0.10.3 原文；LEGACY 标注沿用 v0.11.0

## 4. 变更文件

改动：`twill.py`、`twill.c`、`twill_ref.h`、`twill_kat.h`、`twill_kat.txt`、`twill_gen_headers.py`。
新增：`twill_pbox_options.py`、`TWILL_PBox四选项量化.txt`、`TWILL_v0.11.2_ReleaseNotes.md`。
未改：`twill_tests.py`、`twill_deep_tests.py`、`twill_v11_analysis.py`、`TWILL_v0.11.0_分析.txt`、`Makefile`。
