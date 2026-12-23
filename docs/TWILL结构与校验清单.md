# TWILL：结构与校验清单（v9.1 · 第三方对抗核验后修复）

> **TWILL（斜纹）**：取字节 PBox 的斜向错位、4×4 MDS 经纬交织、轮相关 2/2 斜纹织纹指派 S0/S1 两色纱之象；与 UOV 一样用日常工艺术语给结构性约束命名，缩写即结构描述。命名推导见 `命名候选-TWILL已选.md`。
>
> 代码 `twill.py`，C 第二实现 `twill.c` / `twill_ref.h` / `twill_kat.h` / `Makefile`，恒时实现 `twill_ct.c`，T-table 基准 `twill_ttable.c`，头文件生成器 `twill_gen_headers.py`，会话层 `twill_session.py`，持久化 `twill_persist.py` / `twill_persist2.py`；分析 `twill_analysis.py` / `twill_critique.py` / `twill_v5_upgrade.py` / `twill_deep.py` / `twill_milp.py` / `twill_r15.py` / `twill_cluster.py` / `twill_algebraic.py` / `twill_combined.py` / `twill_audit.py` / `twill_headroom.py`；测试 `twill_tests.py` / `twill_deep_tests.py`。
>
> 教学/实验实现；查表 SBox 非恒时，勿直接用于生产侧信道环境。

## 1a. v9 相对 v8 的改动（深度分析与工程深化，算法/KAT 不变）

**改了 MDS ⇒ KAT 与 v3~v7 全部不兼容**；`twill_kat.txt` / `twill_kat.h` / `twill_ref.h` 由 `twill_gen_headers.py` 重新生成，`python twill.py --kat` 与之 diff 为空。S0/S1、PBox、织纹、轮数、编排、轮常数、AEAD 封装**不变**。

| 类别 | 内容 |
|---|---|
| 零风险性能 | Python `sub_bytes` 改 `bytes.translate`+轮掩码、`permute` 改预计算乘表（等价变换）：约 24→**200 KiB/s**（8~9×），CTR 约 200 KiB/s；C 默认 `make` 用 `-O3 -march=native -funroll-loops` |
| 换 MDS | 30000 次采样最优的 **505 门**非循环矩阵（正 209 + 逆 296），v5~v7 为 568（−63 / 11.1%）；分支数仍 5、系数重量仍 ≤2；KAT 全量重固化 |
| 会话配额 | `MAX_PER_EPOCH` 2^20 → **2^24**（用满 24-bit seq 编码位宽） |
| 测试样本 | T01 400 组、卡方 16384、往返 4096、`--sha256` 25 组、C 端 padding 向量 22 组、大输入 13 组（≤1024 B）、`--verify` 600 组、并发 6×80/4×20 |
| 工程件 | `twill_gen_headers.py`（头文件自动生成）、`Makefile`（默认 O3 构建） |

v7/v8 的严格分析结论仍成立：MILP 16 轮线性 **2^-454**、差分 **2^-557.30**（gap 0）、分区下界 2^-452、nonce write-ahead 持久化。

**v9 新增（8 项全部落地，详见 CHANGELOG.md v9 段与各 txt）**：

| 项 | 产出 | 关键数字 |
|---|---|---|
| 完整特征簇带符号和 | `twill_cluster.py` | R=2 完整 hull 精确：线性 hull |Corr| 2^-11.73、相消因子 0.9058、差分 hull 2^-27.06（放大 2^1.18）；16 轮需 2^326 条等强相长 trail 才触及 2^-128 |
| R=15 减轮曲线 | `twill_r15.py` | 线性 2^-408（gap 0），曲线 R=2..16 全闭合 |
| 代数攻击复杂度 | `twill_algebraic.py` | MQ n=m=2048、**v9.1 修正** d_reg=2049、F5 2^9695 / F4 2^12272 |
| 组合区分器 | `twill_combined.py` | BCT 非平凡极值 S0 6 / S1 10；boomerang 16 轮 2^-487.71；上下各 8 轮区分器 2^-973.9 |
| 恒时/侧信道 | `twill_ct.c` | 32 路 bitsliced，640 组等价；v9.1 同口径：查表版 1 块/次 +360 cyc (2.7%)、恒时版 32 块/次 +2588 cyc (1.9%) |
| 持久化深化 | `twill_persist2.py` | 检查点/压缩、多机 HKDF 前缀分片、幂等重传 `recv_once` |
| SIMD/T-table | `twill_ttable.c` | T-table −20.8~−23.8%（不改默认）；pshufb 约 459 M 乘组/s |
| 样本堆量 | 各测试脚本 | T01 600、卡方 32768、往返 8192、`--verify` 800、大输入 16 组、quartet 8192/档 |

**修掉两个真 bug**：`twill_deep.py` 的 `fwht_lat` FWHT 分块错位（step>1 只取每块 1 行）⇒ 修复后 LAT 与定义一致、Parseval=1、S0/S1 极值对数 1275/255，**推翻 v6/v7 的"S1 仅 1 个 LAT 极值对"结论**；`twill_ct.c` 仿射矩阵反推错误（幂函数非 GF(2)-线性）⇒ 改由 `twill_gen_headers.py` 固化 `AFF0/AFF1`。DDT、MILP 代价、2^-454 / 2^-557.30 均不受影响。

## 1b. v8 相对 v7 的改动（把上轮"一、二"两节余量全部落地）

## 2. MILP 结果（`twill_milp.py`）

**模型**：`x[r][i]∈{0,1}` 为轮 r 字节 i 活跃指示，`a[r][c]` 为该轮列 c 是否有活跃；字节 PBox 方向 `in = x[r][PBOX_INV[4c+j]]`、`out = x[r+1][4c+j]`；MDS 分支数 5 给 `in+out ≥ 5a`、`in≥a`、`out≥a`、`a ≥ 每项`。目标 `min Σ c[r][i]x[r][i]`，代价按 `assign(i,r)` 取盒的 -log2 概率优势。

**口径对齐**（重要）：此前 `twill_deep.py` 的"2 轮精确枚举 24"只枚举**单活跃字节起始**；MILP 允许任意首轮活跃数，同口径（限定首轮恰好 1 活跃）MILP 给 24（线性）/28.2451（差分），与精确枚举**完全一致**。全局口径 R=2 给 20（3 个活跃起始全走 S1），恰与粗口径 5×4=20 相同。

| 项目 | 结果 |
|---|---|
| 16 轮线性 MILP | **2^-454**（全局最优，对偶界 454，gap 0，21.92s，带 2..8 轮窗口割） |
| 16 轮差分 MILP | **2^-557.30**（全局最优，gap 0，72.7s，用差分口径自己的窗口割） |
| 最优 trail 活跃字节 | `[4,6,9,6]×4`，共 100 活跃盒，S1 73 / S0 27 |
| 不相交窗口分区下界 | 2×8 轮窗口 226 → **2^-452**（独立严格验证） |
| 减轮曲线 | R=2..14 已证最优；首个超 2^-128 数据上限 **R=6**（2^-138） |
| 旧口径对比 | 单 trail 粗口径 2^-160、2 轮组乘积 2^-192 → 均偏保守（低估 262 bit） |

**窗口割**：任意 L 轮连续窗口的代价 ≥ 该长度 MILP 精确最优，作为合法不等式注入 16 轮模型，把 LP 松弛收紧到 22 秒可证最优（不加割时 120 秒仍超时）。

⚠️ 口径边界：MILP 给的是**活跃字节模式级最佳单条 trail**（严格上界于最佳特征概率）。完整线性/差分特征的相关是同 (输入掩码, 输出掩码) 下所有 trail 的**带符号和**，可能相消或相长；精确求解需盒级 8-bit 掩码变量 + LAT/DDT 系数的 MILP/#SAT，**未做**。v8 换的 MDS 仍满足分支数 5，故本节所有数字不变。

## 3. 数值余量结论（`twill_headroom.py` / MILP 第 4~6 节）

| 项 | 当前 | 可提高到 | 代价 / 判断 |
|---|---|---|---|
| 织纹 2 轮最优代价 | 24 | **24（已到顶）** | 12870 个 2/2 平衡图案中最高档仅 1620 个，当前 WEAVE 已是其一 ⇒ 无余量 |
| MDS 掩码 XOR 门数（正+逆） | **505**（v8） | 采样最优 505 | v5~v7 为 568，v8 换 30000 次采样最优矩阵（−63 / 11.1%），AES 同口径 400；KAT 已重固化 |
| S1 幂指数谱 | (LAT,DDT)=(32,6) | 等价类外最优档 **(16,16)**（如 e=31，次数 5） | 换 e=31 得线性 2^-600 / 差分 2^-454，最弱口径 454 与当前持平；只是把弱点从线性侧搬到差分侧，不建议换 |
| Python 整体吞吐 | **约 200 KiB/s**（v8） | 已落地 | 原 23 KiB/s，8~9×；CTR 约 200 KiB/s；`bytes.translate` + 掩码 / 预计算乘表，KAT 不变 |
| C 端吞吐 | **约 20~24 MiB/s**（v8，多次观测） | 已落地 O3 | `make` 默认 O3；与 O2 差异在测量噪声内；再上一档需 T-table/SIMD（收益未量化） |
| MAX_PER_EPOCH | **2^24**（v8） | 2^24 | 已用满 24-bit seq 编码位宽 |
| EPOCH_LIMIT | 256 | 256 | 已用满 8-bit epoch 编码位宽 |

**理论顶（不可再提高）**：8-bit SBox DDT=4 / LAT=16 / 分量次数 7；4×4 MDS 分支数 5；MDS 系数汉明重量 ≤2；字节 PBox 单 16-循环/列完备/不保持行列分块；两表相同项 0/256、不动点 0/0；tag 128 bit、nonce 96 bit、分组 128 bit 均为标准口径。

## 4. nonce 持久化（`twill_persist.py`）

闭合 v6 清单第 9.5 项。

- 状态目录：`state.json`（magic/version/epoch/seq/根密钥指纹/前缀指纹/轮换 label 链/当前密钥指纹，**不存密钥**）、`recv.journal`（append-only，每行 24 hex）、`state.lock`（`fcntl.flock`）。
- **发送侧 write-ahead**：算出 nonce → 先把 `seq+1` 原子落盘（`mkstemp` + `os.replace` + 文件/目录 `fsync` + **回读校验重试**）→ 才返回 nonce。崩溃最多浪费一个 nonce，绝不复用。
- **接收侧 write-ahead**：查重 → 先把 nonce append 到 journal 并 fsync → 才验证 tag。at-most-once 语义：崩溃窗口内至多丢一条合法消息，绝不重复接受。
- 启动校验根密钥指纹与前缀指纹；按 `labels` 重放 HKDF 派生链恢复轮换后的当前密钥，并校验 `cur_fp`；`rotate`/`close` 同步落盘与清理。
- 自检：崩溃重启、跨进程重放、错密钥拒绝、轮换后重启重放派生链、4 进程并发 200 nonce 全局唯一，全部通过；回归测试 `twill_deep_tests.py` H 节用小规模版固化。
- 实测踩到并修掉两个工程 bug：沙箱 FS 上 `os.replace` 后短时回读到旧内容（加回读校验+重试解决，这是 write-ahead 正确性的硬保证）；自检脚本 `global ok` 判定失效导致假"0 项失败"。

## 5. 参数与结构（不变）

| 项 | 取值 |
|---|---|
| 分组 / 密钥 / 轮数 / 搅拌 | 128 / 256 / 16 / STIR=6 |
| 状态 | 16 字节，列优先 4×4，大端 |
| GF(2^8) 模 | 0x11D |
| S0 / S1 | x^254+b=0x5A（DDT4/LAT16/次数7）；x^7+b=0x02（DDT6/LAT32/次数3），非 EA 等价 |
| S 层指派 | `WEAVE` 轮相关 2/2 斜纹，每轮 8:8，4 图案周期 |
| MDS | 轻量非循环 4×4，分支数 5，系数重量 ≤2，v8 掩码门数 505 |
| 字节 PBox | 单 16-循环、列完备、不保持行/列分块 |
| 轮常数 | 136 个 32-bit 字 |
| nonce / tag / HKDF salt | 96 bit / 128 bit / `TWILL-128-v1`+nonce |

## 6. 测试矩阵

| 层 | 入口 |
|---|---|
| 自检 | `python twill.py` |
| 恒时版 / T-table 基准 | `make` 后 `./twill_ct` / `./twill_ttable` |
| v9 深度分析 | `python twill_r15.py` / `twill_cluster.py` / `twill_algebraic.py` / `twill_combined.py` |
| 持久化深化自检 | `python twill_persist2.py` |
| C 构建 | `make` / `make check`（默认 O3） |
| 头文件重生成 | `python twill_gen_headers.py`（换 MDS/SBox/PBox/轮数后必跑） |
| C 互操作 + 标准向量 | `./twill` |
| 任意 SHA256 对拍 | `./twill --sha256 <hex>` |
| 批量跨语言对拍 | `./twill --batch`（见下方输入输出契约） |
| 认证/解密路径对拍 | `./twill --verify`（见下方输入输出契约） |
| 补充分析 / 评审核验 / v5 升级核验 | `twill_analysis.py` / `twill_critique.py` / `twill_v5_upgrade.py` |
| 深度分析（谱/trail） | `python twill_deep.py` |
| **MILP 严格界 + 数值余量搜索** | `python twill_milp.py` |
| **数值余量清单** | `python twill_headroom.py` |
| 审计复检 | `python twill_audit.py`（0 项发现） |
| 扩展测试 / 深度回归 | `python twill_tests.py` / `python twill_deep_tests.py`（含 I 节对抗修复回归） |
| 会话层 / 持久化自检 | `python twill_session.py` / `python twill_persist.py` |

## 6b. 批量接口输入输出契约（v10.3 / F15 固定）

- **`./twill --batch`**：每行输入恰对应一条输出。合法行 → stdout 结果行 `C(32hex) SEALED(hex)`；非法行（字段数错位/空字段、固定长度 hex 非法、奇数长度 hex、PT/AAD hex 非法、字段超 8192 B、行超 40000 B 截断）→ stderr `skip: <原因>` 诊断行。按 `(stdout 结果 ∪ stderr skip)` 即可逐行对齐；**无静默丢弃行**。
- **`./twill --verify`**：每行输入恰一结果行 `OK <pthex>` 或 `NO`（含字段数错位、超长行截断、非法 hex、认证失败）。
- 输入字段以空格/制表分隔，`-` 表示空字段；多余字段同样判为非法，不会当作合法行忽略。

## 6c. 接口/协议层纪律（v10.3 写死）

- **nonce 唯一性**：CTR 固有 keystream 复用，`ct1^ct2 == p1^p2` 在 nonce 重用时可复现；`seal` 本身不防重。会话层 `PersistentSession` 的 write-ahead 与 `NodeRegistry` 的 HKDF 前缀分片必须保证全局 nonce 唯一，不得省略。
- 恒时比较：tag 比较 rdtsc 实测无错误位置泄漏；查表默认版非恒时，安全侧选项为 `twill_ct.c` / `twill_simd.c`。
- SIMD 吞吐比为单负载单次测量、并发下 1.33~2.33× 波动，不作稳定性能证据。
- 2^-454 / 2^-557.30 是严格最佳单 trail 上界（必要条件 / 余量指标），不写成安全证明。

## 7. v10 / v10.1 / v10.2 / v10.3 补完情况与剩余缺口

**v10 已补**：整轮 SIMD（`twill_simd.c`，pshufb，单负载 1.33~2.33× 波动）、盒级 hull DP（`twill_v10_cluster.py`）、DFA 结构评估（`twill_dfa.py`）、多机 NodeRegistry（`twill_multinode.py`）、测试样本第二轮堆量；Makefile 新增 `twill_simd` 目标。详见 `TWILL_v10更新说明.md`（v10.3 修订）与各版收口说明。v10.3 另关闭 F15（批量模式每行恰一输出契约，见 6b/6c）。

**剩余**：

1. **16 轮全空间特征簇带符号和**：2048 个 0/1 掩码变量 + 每活跃盒 65025 项系数 + 符号 SAT。v10 已给出 R=2 候选掩码上全中间 trail 的带符号和、R=3 top-K DP、平凡相长上界的正确概率口径与 2^326 相长门槛 —— **规模与形状明确，但仍未精确求解**；把 454 从必要条件推进到充分条件的唯一硬路径。
2. **硬件侧信道**：功耗/电磁、实际故障注入、ISW 掩码实现；bitsliced 与 SIMD 版只解决 cache-timing / 数据相关内存索引。
3. **测试样本继续堆量**：卡方检出力随 √N 增长，排除 2^-k 量级偏差约需 2^2k 样本，零风险可无限加。
4. **CAVP 类合规向量 / 形式化验证**：自研算法短期内无合规入口；公开密码分析（ePrint / ToSC / FSE）是更现实的下一步。
5. **幂函数 SBox 低次 Gröbner 基**：v10.1 已量化 GF(2) 位级 ANF 低次关系维数（38/24/470/441），但整体 MQ 的利用方式未闭环。
6. **第三方对抗测试**：v10 / v10.1 核验与加强攻击均已完成，F9–F12 于 v10.1、F13 于 v10.2、F15 于 v10.3 收口；v11 判废清单加入 F13 快照自洽校验、F15 每行恰一输出两条。

以上均为工程/分析深化，不影响现有结构、KAT 与测试结论的正确性。
