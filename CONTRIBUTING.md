# Contributing

感谢参与 TWILL。本项目是**教学 / 实验密码实现**，不是生产级密码。

## 前置要求

- 熟悉 SPN 结构、宽轨迹策略、差分/线性密码分析基础
- 阅读 [`SECURITY.md`](SECURITY.md) 的已知问题表与口径提醒
- 阅读 [`docs/TWILL_算法规格.md`](docs/TWILL_算法规格.md)

## 环境

```bash
# Python 3.10+，numpy
python3 -c "import numpy; print(numpy.__version__)"

# 编译侧信道探针（aarch64 / x86 均可）
cd tools
gcc -O2 -fPIC -shared -o libprobe3.so probe3.c
gcc -O2 -fPIC -shared -o libprobe_a64.so probe_a64.c
```

x86 平台可另用包内 `tools/cache_probe.c`（`clflush` / `rdtsc`）。

## 测试套件

改动前先跑一遍基线：

```bash
cd src && python3 twill.py --kat     # KAT 向量
cd src && python3 twill.py           # 全量自检（约 10 分钟）

cd tools
python3 t01_correctness.py    # 51 项：KAT / 往返 / 三后端等价 / AEAD 契约 / 篡改矩阵
python3 t02_perf.py           # 性能
python3 t03_sidechannel.py    # 秘密索引审计 / 三级预言机 / 时间检验 / TVLA
python3 t04_birthday.py       # 生日界 / 减轮碰撞
python3 t05_extra.py          # 积分 / 滑动自相似 / 活跃盒 / 相关密钥 / 雪崩 / 谱重验
python3 t06b_paired.py        # 真实 cache 配对测量
python3 t07_fault.py          # 故障注入 DFA
python3 t08_verify_fix.py     # 验证恒时 P 层消除了 v0.11.8.1 的漏洞
```

包内既有自检：

```bash
cd src
python3 twill_session.py      # nonce 历史 / 零化 / 轮换
python3 twill_persist.py      # write-ahead 持久化
python3 twill_persist2.py     # 检查点 / 多机分片 / 幂等重传
python3 twill_multinode.py    # NodeRegistry
```

## 改动分类与 KAT

| 改动类型 | KAT | 必须做 |
|---|---|---|
| 恒时化 / 掩码 / 性能优化（等价变换）| **不变** | 跑 `t01` 确认等价，标注吞吐变化 |
| 改 SBox / MDS / PBox / 织纹 / 轮数 / 编排 / 动态盒 | **全部重固化** | 重跑 `twill_gen_headers.py`，更新 `twill_kat.txt`，Release Notes 标注「KAT 不兼容」|
| 改 AEAD 封装（tag / nonce / SIV）| **AEAD KAT 变** | 分组 KAT 与 CTR keystream 应保持不变，需确认 |
| 文档 / 测试脚本 | 不变 | 无 |

**KAT 权威是 `docs/twill_kat.txt`。** 改算法后必须重新固化，
并禁止与旧版向量混用。

## 报告安全问题的正确方式

**不要开公开 issue。** 走 [`SECURITY.md`](SECURITY.md) 的私密渠道
（GitHub Security Advisory / Gitee 私信 / 邮件）。

## 密码学结论的表述纪律

本项目在 v0.11.8.0 曾因「把没测出来写成防御有效」被第三方核验指出。
提交时必须遵守：

1. **区分「测试通过」与「漏洞消除」。** 声称某项安全性质成立时，必须给出
   判据、样本量、功效界与正对照。
2. **「未检出」≠「无泄漏」。** 例如 `open_` 的 tag 比较在 8 次重复中
   显著性随机翻转（显著 3/8），只能说「未检出位置敏感性」，不能说「已验证恒时」。
3. **单 trail 上界不是安全证明。** 2^-816（MILP gap=0）是必要条件 / 余量指标；
   16 轮全空间特征簇带符号和（2048 变量符号 SAT）仍未精解。
4. **量化泄漏，不做定性断言。** 例如「O1 预言机 17 次查询恢复 `rk[0]` 全部 128 bit」
   而不是「存在侧信道风险」。
5. **如实标注未做项。** 真实 cache 攻击、真实功耗/EM、物理故障注入本机均不可做。

## 提交信息规范

```
<类型>: <简述>

<详细说明：改了什么、为什么、实测数字>

验证：<跑过哪些测试、关键数字>
```

类型：`feat` / `fix` / `sec`（安全加固）/ `perf` / `docs` / `test` / `refactor`

安全加固请用 `sec:`，例如：

```
sec: P 层恒时化，消除秘密索引泄漏

漏洞：permute() 用 _FWD_TAB[i][j][src[j]]，索引是秘密状态字节
  - 128 KiB 秘密索引表空间，每块 4096 次秘密索引
  - O1 预言机 17 次查询恢复 rk[0] 全部 128 bit

修复：oblivious gather + 位级 GF(2^8) 矩阵乘

验证：6800 组逐字节等价、KAT 不变、O1/O2 攻击失效、
      P 层时间 t -11.2 -> -2.1、代价 P 层 3.00x
```

## 代码风格

- Python：PEP 8，4 空格，注释说明**为什么**而不只是**是什么**
- 常量与派生公式必须标注来源（哪个版本固化、为什么选这个值）
- 安全相关的函数必须写清恒时性假设与已知限制

## 许可

提交即表示同意按 MIT 许可（见 `LICENSE`）授权。
