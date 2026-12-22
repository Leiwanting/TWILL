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

**v0.11.8.1** — 算法与 KAT 未变，本版为对抗核验后的测量/口径修复版。
测试报告见 [`docs/TEST_REPORT_v0.11.8.1.md`](docs/TEST_REPORT_v0.11.8.1.md)。

## ⚠️ 已知问题

**P 层存在秘密索引查表，不是恒时实现。**

`permute()` 用 `_FWD_TAB[i][j][src[j]]`，`src[j]` 是秘密状态字节：

- 256 张表 × 256 B = 64 KiB，正逆合计 **128 KiB** 秘密索引表空间
- 每块 **4096 次**秘密索引
- 密钥编排 `sub_word32` 另有 512 B 表、每密钥 3264 次秘密索引

S 层自 v0.11.7 起是 oblivious 全表扫描（访问序列恒为 `0..255` 循环，与输入无关），
**但该性质不覆盖 P 层**。`twill.py` 中「默认查表已是恒时（无数据相关内存索引）」
的表述需要按此修正。

在访问模式预言机（完整地址轨迹 / EM 探针 / 指令级 trace）下实测可恢复：

| 预言机粒度 | 查询数 | 恢复结果 |
|---|---|---|
| 有序字节值 | 17 | `rk[0]` 128/128 bit + `pb_0` 完整 |
| 字节值多重集 | 33 | `rk[0]` 128/128 bit |
| 64B cache 行 | 17 | `rk[0]` 32/128 bit + `pb_0` 完整 |

另有 DFA：倒数第二轮单字节故障注入，**2 个故障即可完全恢复 `rk[R]` 全部 16 字节**（含满轮 R=16）。

需要抗侧信道的场景请用 `twill_ct.c`（bitsliced）或 `twill_ct_masked.py`（ISW），
并注意这两条路径只处理 S 层。

## 目录

```
src/      核心实现（twill.py 主实现；twill.c 为冻结于 v0.11.2 的 LEGACY C 端）
tests/    包内既有测试与分析脚本
tools/    本次测试套件（t01~t07）+ 侧信道探针源码
docs/     规格、清单、变更日志、各版本核验收口、测试原始输出
```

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
| 默认（oblivious S 层 + 查表 P 层） | 仅 S 层 | 17.9 KiB/s |
| `CT_TABLE_DEFAULT=False`（translate） | 否 | 37.6 KiB/s |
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

见仓库根目录 `LICENSE`（若缺省则保留所有权利）。
