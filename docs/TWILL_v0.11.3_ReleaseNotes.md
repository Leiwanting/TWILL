# TWILL v0.11.3 · Release Notes

交付：`TWILL_v0.11.3_Release.zip` 与 `TWILL_v0.11.3_Release.7z`（内容逐字节一致）。

**Step B（轮相关动态 PBox）单独起分支落地，仅 Python 实现；C 端不跟进，冻结于
v0.11.2 并标 `[FROZEN v0.11.2 / LEGACY]`。** A+D 的产物一个字节没动。

---

## 1. 接口（图里问的那一页）

**挂点**：`S_r` 之后、折叠 MDS 之前；`P[0]`（`INITIAL_P` 前置扩散）显式用 **r=0 派生排列**，无例外轮。

```
正向  P_r(x) = MDS_FWD · Q_r · x，  (Q_r·b)[j] = b[PB_r[j]]
逆向  P_r⁻¹(y) = Q_r⁻¹ · MDS_BWD · y，  out[i] = (MDS_BWD·y)[PB_INV_r[i]]
```

**输入 / 派生**（与 `key_schedule` 解耦，轮密钥未改动）：

```
prk    = HMAC-SHA256(key="TWILL-P-v1-DOMAIN", msg = rk[r-1] || rk[r])
         r=0 时 msg = rk[0] || rk[0]
stream = SHA256(prk || "TWILL-P" || r || ctr) 拼接 8192 B
PB_r   = 循环拉丁方 L[c][col]=(c+col)%4 + Fisher-Yates 洗源列，
         双筛「单 16-循环 + 列完备」，按 r 顺序会话级去重
```

- 域分隔 `TWILL-P` 与现有 AEAD 的 `TWILL-128-v1` salt、持久化纪元标签空间不冲突
- SHA256 计数器流驱动 Fisher-Yates，**不用 Python `random.Random`**，无 PRNG 歧义
- 16 轮 × (PB 16 B + PBI 16 B) = **512 B**；P[0] 额外 32 B ⇒ 会话级缓冲 544 B（非固化常量）

**与折进 MDS 的静态层共存**：`out[i] = XOR_j MDS_FWD[i][j] · in[PB_r[j]]`。
乘表查找 **256 次不变**、`MDS_FWD/MDS_BWD` 系数与 7992 门不变、分支数 17 不变。
精确含义是：**A 折掉的是静态 PBOX_INV 索引层，B 回来的是全新的轮相关独立层**，
二者不叠加、不冲突；v0.11.2 文档里「无独立 PBox 层」指前者，本版不篡改历史文档。

## 2. 独立验证（`twill_v113_branch_b.py`，0 项 FAIL）

- 16 密钥 × 17 轮 = 272 个派生排列：**全部**单 16-循环 + 列完备；每密钥 **17/17 互异**；无恒等排列
- 与静态 `PBOX_INV` 完全相同的排列 **0/272**（B 不参照静态排列）；相同位置 0~3/16
- 17 轮 × 20 组 `P_r⁻¹∘P_r = I`；`dc=None` 静态折叠口径保持 A+D 等价
- 16 密钥 × 15 对相邻轮 P 排列全不同（无重复轮层）；同轮跨 16 密钥 272/272 互异
- 固化 KAT 4 组重放一致；C 端确未实现 TWILL-P 派生（Python-only 如实标注）

## 3. 数值重验（全部与 A+D 一致，符合"数值已到顶"）

| 验收口径 | v0.11.3 |
|---|---|
| 分支数 | **17** |
| R1 / R2 活跃盒 | **16 / 16**，2 轮窗口 ≥17 |
| 积分 | R=1 全 16 字节平衡、**R=2 消失** |
| 16 轮单 trail（MILP gap=0） | 线性/差分均 **2^-816**，活跃盒 136，`[16,1,16,1]`×4 |
| 雪崩 | 64.655/128（400 组） |
| 系数门数 | 正向 7992 / 合计 16061 |

口径边界不变：单 trail 是**必要条件**，完整特征簇带符号和（盒级 MILP / 符号 SAT）未精解；
B 买的是**结构攻击面**（滑动/自相似/跨轮对称），不是数值提升。

## 4. KAT 必重固化（图里"KAT 固化保留"的更正）

B 改变每轮输入映射 ⇒ 密文全变。**KAT 已全量重固化**（`twill_kat.txt`），
分组 KAT#2 现为 `0D58F23DE498B89D42CACADB9C200970`；CTR keystream 与 AEAD sealed/tag 同步变更。
原样保留的是**结构与参数**：`MDS_FWD/MDS_BWD`、7992 门、分支数 17、R1/R2、2^-816、积分 R=2。

## 5. C 端 LEGACY 口径（用户决定"不要 C 端只做 Python"）

- `twill.c` / `twill_ref.h` / `twill_kat.h` **冻结于 v0.11.2**，仅加 `[FROZEN]` 头注释，不改代码/常量/向量
- `make check` 只验证 LEGACY C 端自检（20 项 KAT + 失败向量 + FIPS/RFC 标准向量仍 **0 失败**），
  **不代表与 Python 端 KAT 一致**；`twill_gen_headers.py` 标 LEGACY，勿用于新 Python KAT
- 扩展测试 T01 改 **Python-only 自洽**（1200 组）、T12 改 LEGACY C 端自检标注；
  深度回归 E/G/F5' 与审计 F' 同样改 Python-only（19 组大输入 / 1600 组认证路径 / 8192 B 双字段），
  覆盖强度不降，但不再做跨语言对拍结论
- 四份简介仍逐字节等于 v10.3 原文

## 6. 全链路状态（包内解压实测）

`make`/`make check` 零警告且 0 失败、`python twill.py --kat` 与 `twill_kat.txt` diff 为空、
扩展测试 34 条 / 深度回归（含 J 节 Step B 断言）/ `twill_v11_analysis.py` / 
`twill_v113_branch_b.py` / `twill_pbox_options.py` / 会话层 / 持久化 / 多机 / 审计自检
**全部 0 失败**。

## 7. 变更文件

改动：`twill.py`、`twill_kat.txt`、`twill_tests.py`、`twill_deep_tests.py`、
`twill_v11_analysis.py`、`twill_audit.py`、`Makefile`、
`twill.c`（仅注释）、`twill_gen_headers.py`（仅注释）、`TWILL_v0.11.0_分析.txt`（重生成，文件名沿用）。
新增：`twill_v113_branch_b.py`、`TWILL_v0.11.3_B分支验证.txt`、`TWILL_v0.11.3_ReleaseNotes.md`。
冻结不动：`twill_ref.h`、`twill_kat.h`、四份简介。

## 8. 仍开放

完整特征簇带符号和、盒级 MILP/#SAT；恒时/掩码实现与侧信道；
组合区分器最优界；第三方公开密码分析；C 端若未来要跟进 B 需同构实现 TWILL-P 派生并重新对拍。
