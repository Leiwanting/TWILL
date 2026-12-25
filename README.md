# TWILL

自研 SPN 分组密码。**教学 / 实验实现，不是生产级密码**。

```
分组 128 bit · 密钥 256 bit · 16 轮
S 层   两张自制 8-bit 盒，逐轮由轮密钥派生（动态 SBox）
P 层   轮相关动态 PBox + 16×16 Cauchy MDS（分支数 17）
编排   含 SBox 的非线性搅拌（STIR=6），轮常数由 SBox 迭代生成
封装   SIV 合成 IV + CTR + HMAC-SHA256 截断 128-bit tag
```

不依赖 FIPS-197 常量：SBox 自制、域 `0x11D`、MDS 自搜、PBox 自搜。

## 当前版本

**v0.13.0.0** — **MAJOR：KAT 全部重固化**。P 层升级：拉丁方随机化（P1）、MDS 后置换 R_r（P3）、
派生解耦（P4）；含 v0.12.1.0 的位打包 P 层（22.7 µs）与惰性派生。`seal` 64 KiB **164.53 KiB/s**。

发布说明见 [`docs/TWILL_v0.13.0.0_ReleaseNotes.md`](docs/TWILL_v0.13.0.0_ReleaseNotes.md)。

**v0.12.0.0** — **MAJOR：KAT 全部重固化**。落地 7 项加固 —— 动态盒参数与轮密钥解耦（B）、
轮密钥 256-bit 折叠（A2）、密钥编排恒时化（C）、掩码路径 oblivious P 层 + SystemRandom（F1/F2）、
末 3 轮冗余故障检测（E1）、批量 BLAS 加密（L1）。

发布说明见 [`docs/TWILL_v0.12.0.0_ReleaseNotes.md`](docs/TWILL_v0.12.0.0_ReleaseNotes.md)；
历史版本见 `docs/` 下各 ReleaseNotes 与 [`docs/CHANGELOG.md`](docs/CHANGELOG.md)。
旧 KAT 见 git 历史（`git show v0.11.9.0:docs/twill_kat.txt`）。

## v0.12.0.0 变更概览

| 项 | 改动 | 实测 |
|---|---|---|
| B | `dyn_ctx` 派生：`HMAC-SHA256("TWILL-DYN-v1", rk[r-1]\|\|rk[r])` → SHA256 两轮展开 | 盒表反解轮密钥 2/2 → **0/2** |
| A2 | `rk[r] = W[0..3] XOR W[4..7]` | rk[0] 差分汉明重量 40.81 → **63.22**（min 47）|
| C | `sub_word32` 恒时全表扫描 | `key_schedule` 1.10 → 18.33 ms（每密钥一次）|
| E1 | 保存 `x_{R-2}` 重算最后 3 轮，不一致抛 `FaultDetected` | R=14/15/16 各 200/200 检出；代价 1.149× |
| F1/F2 | 掩码路径 P 层 oblivious gather；RNG 默认 `secrets.SystemRandom()` | ISW d=1/d=2 逐块等价 |
| L1 | `encrypt_blocks_batch`（numpy BLAS，`BATCH_BLOCKS=64`）| B=64 时 2.8~4.0×；`seal` 64 KiB **42.97 KiB/s** |

**D3 跳过**：`dyn_ctx` 的 `lru_cache` 预热只前移泄漏时刻、不消除。
**C 未加开关**：全局开关仍是 4 个（`INITIAL_P` / `DYN_MODE` / `CT_TABLE_DEFAULT` / `CT_PERMUTE_DEFAULT`）。

## ✅ v0.11.9.0 已修复：P 层秘密索引

v0.11.8.1 实测确认 `permute()` 用 `_FWD_TAB[i][j][src[j]]`，索引是秘密状态字节：
128 KiB 秘密索引表空间、每块 4096 次秘密索引，访问地址序列是秘密状态的单射函数。
**O1 预言机 17 次查询、O2 预言机 33 次查询均可恢复 `rk[0]` 全部 128 bit。**

v0.11.9.0 把 P 层拆成两个无秘密索引的步骤：

- **oblivious gather**：`eq = (PB_r[:,None] == IDX16[None,:])` 形状恒为 `(16,16)`，不依赖 `PB_r` 取值
- **位级 GF(2^8) 矩阵乘**：预计算公开常量位矩阵 `_MDS_BITS`，纯 AND/XOR，无查表

| 指标 | v0.11.8.1 | v0.11.9.0 |
|---|---|---|
| 秘密索引表空间（数据路径）| 128 KiB | **0** |
| 每块秘密索引次数 | 4096 | **0** |
| 200 明文访问签名互异指纹 | 200/200 | **1/200** |
| O1 / O2 预言机 | 17 / 33 查询恢复 `rk[0]` 128 bit | **攻击失效** |
| P 层时间侧信道 t | −11.2（显著）| **−2.1（未见显著）** |
| P 层耗时 | 24.7 µs | 74.1 µs（3.00×）|
| 整块吞吐 | 18.49 KiB/s | 9.48 KiB/s（1.95×）|

需要旧性能且接受侧信道风险时显式回退：`T.CT_PERMUTE_DEFAULT = False`。

### 仍未恒时化（v0.12.0.0 更新）

| 项 | 说明 |
|---|---|
| `dyn_ctx` 的 `lru_cache` | key 是轮密钥元组。时间面，非密码学泄漏；**D3 跳过**（预热只前移时刻、不消除）|
| `open_` 的 tag 比较 | 未验证恒时（8 次重复显著 3/8）|

> `sub_word32` 已于 v0.12.0.0 恒时化（C）；掩码路径 P 层已于 v0.12.0.0 改为 oblivious gather（F1）。

### 其他已知问题

- **DFA**：v0.12.0.0 起 E1 默认检测最后 3 轮注入（R=14/15/16 各 200/200 检出，代价 1.149×）；更早轮次不检出。恒时化不防故障注入。
- **`open_` 的 tag 比较**：时间检验未见位置敏感性，但 8 次重复中显著性随机翻转（显著 3/8），**未检出 ≠ 已验证恒时**。
- **真实 cache 行级攻击**：本机 aarch64 + 520.8 ns tick + PMU 未暴露，信号实测存在（单 j 命中组快 5.26 tick、16 位置 argmin 15/16），但完整 `rk[0]` 恢复未成功。
- **真实功耗/EM**：需示波器 / EM 探针，未做。

## 目录

```
src/      核心实现（twill.py 主实现；twill.c 为冻结于 v0.11.2 的 LEGACY C 端）
tests/    包内既有测试与分析脚本
tools/    本次测试套件（t01~t08）+ 侧信道探针源码
docs/     规格、清单、变更日志、各版本核验收口、测试原始输出、升级选项
```

社区与治理文档：

| 文件 | 内容 |
|---|---|
| [`AUTHORS`](AUTHORS) | 贡献者与致谢 |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | 贡献指南 |
| [`SECURITY.md`](SECURITY.md) | 安全策略、已知问题、报告渠道 |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | 行为准则（含密码学项目的额外要求）|
| [`docs/UPGRADE_OPTIONS.md`](docs/UPGRADE_OPTIONS.md) | **升级选项清单（A~L，只列不改）** |

## 快速开始

```bash
cd src
python3 twill.py --kat        # 输出 KAT 向量
python3 twill.py              # 全量自检（约 7 分钟）
python3 twill.py --trace <P> <K>   # 逐轮状态
```

测试套件（需先编译探针）：

```bash
cd tools
gcc -O2 -fPIC -shared -o libprobe3.so probe3.c
gcc -O2 -fPIC -shared -o libprobe_a64.so probe_a64.c
python3 t01_correctness.py    # 51 项
python3 t02_perf.py
python3 t03_sidechannel.py
python3 t04_birthday.py
python3 t05_extra.py
python3 t06b_paired.py        # 真实 cache 测量
python3 t07_fault.py          # DFA
```

## 实现口径

| 路径 | 恒时性 | 吞吐（本机 aarch64） |
|---|---|---|
| 默认（恒时 S 层 + 恒时 P 层） | **是** | 9.48 KiB/s |
| `CT_PERMUTE_DEFAULT=False`（查表 P 层） | 否 | 18.49 KiB/s |
| `CT_TABLE_DEFAULT=False`（translate S 层） | 否 | 12.50 KiB/s |
| `ct=True`（bitsliced 32 路） | 是 | 1.20 KiB/s |
| `masked=d`（ISW d 阶） | 是（探针模型） | 0.01 KiB/s |

C 端 `twill.c` 自 v0.11.3 起冻结于 v0.11.2（Step B 轮相关动态 PBox 仅 Python 实现），
KAT 已与 Python 端分叉，**禁止跨语言对拍结论**。

## 安全边界口径

- 16 轮单 trail 上界 2^-816（MILP gap=0）是**必要条件 / 余量指标**，不是安全证明。
- 完整特征簇带符号和（盒级 MILP / 符号 SAT）未精解，是唯一硬路径缺口。
- nonce 唯一性必须由会话层 / 持久化层保证；`seal()` 本身不防重。
- SIV 在 2^64 条消息内抵抗 nonce 误用（tag 128-bit 生日界）。

## 许可

**AGPL-3.0-only** — GNU Affero General Public License v3.0，仅限第 3 版，见 [`LICENSE`](LICENSE)。
源码文件头已加 `SPDX-License-Identifier: AGPL-3.0-only`。
注意：论文预印本的 ePrint 许可证是投稿时单独选择的，不改变本仓库代码的许可。

## 论文（预印本）

- [`paper/TWILL_v0.13.0.0_preprint.pdf`](paper/TWILL_v0.13.0.0_preprint.pdf) — v0.13.0.0 设计说明（英文，8 页，ePrint 投稿草稿）
- 源文件 `paper/TWILL_v0.13.0.0_preprint.tex`；投稿信息 `paper/EPRINT_SUBMISSION.md`

## 多语言实现（四端同步）

| 语言 | 文件 | 依赖 |
|---|---|---|
| Python（主实现）| `src/twill.py` | numpy（恒时/掩码路径在 Python）|
| Java | `ports/java/TWILL.java` | JDK 内置（MessageDigest/Mac）|
| Rust | `ports/rust/main.rs` | 仅 std（自带 SHA-256/HMAC）|
| C（Linux x86_64）| `ports/c/twill.c` | 仅 libc（x86_64：`x86_64-linux-gnu-gcc -O2 -static`）|

四端 KAT 完全一致（`ports/check_kat.sh` → `ports KAT OK`）。
详见 [`ports/README.md`](ports/README.md)。
