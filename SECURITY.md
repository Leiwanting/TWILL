# Security Policy

## ⚠️ 首要声明

**TWILL 是教学 / 实验密码实现，不是生产级密码。未经独立密码分析与合规认证，
不得用于保护真实资产。**

自研密码的风险不在于「实现有 bug」，而在于「算法可能有未知弱点」。
公开的密码分析（ePrint / ToSC / FSE）是比自我测试更现实的验证路径。

## 支持的版本

| 版本 | 状态 | 安全支持 |
|---|---|---|
| **v0.12.0.0** | 当前 | ✅ 全部（KAT 与 ≤ v0.11.9.0 不兼容）|
| v0.11.9.0 | 已归档 | ⚠️ 存在已修复问题的残留（见下）|
| v0.11.8.1 | 已归档 | ⚠️ 存在已确认的 P 层秘密索引泄漏 |
| ≤ v0.11.7 | 已归档 | ❌ 无 |

**v0.11.9.0 之前的所有版本在数据路径上存在秘密索引查表**（见下文「已知问题」），
处理敏感数据时必须升级到 **v0.12.0.0** 或更新版本（v0.11.9.0 仍有下表残留问题）。

## 报告安全问题

### 不要开公开 issue

密码实现的安全问题在修复发布前不应公开讨论。

### 报告渠道

- **GitHub Security Advisory**（推荐）：
  <https://github.com/Leiwanting/TWILL/security/advisories/new>
- **Gitee 私信**：<https://gitee.com/laevataina>
- **邮件**：3660221094@qq.com

### 报告内容

请尽量包含：

1. 受影响版本与配置（`CT_PERMUTE_DEFAULT` / `CT_TABLE_DEFAULT` / `ct` / `masked` 的取值）
2. 复现步骤或最小复现代码
3. 攻击模型（同进程 / 跨进程 / 跨核 / 物理接触）
4. 泄漏量或恢复的密钥材料
5. 是否已公开或计划公开

### 响应时间

| 阶段 | 目标 |
|---|---|
| 确认收到 | 7 天内 |
| 初步评估 | 14 天内 |
| 修复方案 | 30 天内 |
| 发布修复 | 视严重程度，紧急问题 7 天内 |

### 披露政策

- 请给予 90 天修复窗口
- 修复发布后可公开披露，报告者将被列入 `AUTHORS` 的致谢（除非要求匿名）
- 严重问题会发布 CVE 风格的说明与升级指引

## 已知问题

### 已修复（v0.12.0.0，MAJOR — KAT 全部重固化）

| 问题 | v0.11.9.0 状态 | v0.12.0.0 修复 |
|---|---|---|
| 动态盒表可反解轮密钥字节 | 恢复盒表 ⇒ 反解 `rk`（实测 2/2 匹配）| **B**：HMAC-SHA256 密钥化派生，反解 **0/2** |
| `rk[0]` 扩散未饱和 | 差分汉明重量均值 40.81 / min 16 | **A2**：256-bit 折叠 ⇒ **63.22 / min 47** |
| 密钥编排 `sub_word32` 查表 | `S0[v]`/`S1[v]`，3264 次/密钥 | **C**：恒时全表扫描（`key_schedule` 1.10 → 18.33 ms）|
| 掩码路径 P 层秘密索引 | `st[pb[j]]`，128 KiB 残留 | **F1**：oblivious gather |
| 掩码路径 RNG 非密码学 | `random.Random(secrets.randbits(64))` | **F2**：默认 `secrets.SystemRandom()` |
| 末三轮故障注入 DFA | 2 故障恢复 `rk[R]` 16 字节 | **E1**：默认保存 `x_{R-2}` 重算三轮，不一致抛 `FaultDetected`；代价 1.149× |

### 已修复（v0.11.9.0）

**P 层秘密索引查表**

`permute()` 曾用 `_FWD_TAB[i][j][src[j]]`，索引是秘密状态字节：

| 指标 | ≤ v0.11.8.1 | v0.11.9.0 |
|---|---|---|
| 秘密索引表空间（数据路径）| 128 KiB | **0** |
| 每块秘密索引次数 | 4096 | **0** |
| O1 预言机（完整地址轨迹 / EM）| 17 次查询恢复 `rk[0]` 全部 128 bit | 攻击失效 |
| O2 预言机（字节值多重集）| 33 次查询恢复 `rk[0]` 全部 128 bit | 攻击失效 |
| P 层时间侧信道 Welch t | −11.2（显著）| −2.1（未见显著）|

修复方式：oblivious gather（掩码形状恒为 `(16,16)`）+ 位级 GF(2^8) 矩阵乘（公开常量位矩阵）。
详见 `docs/TWILL_v0.11.9.0_ReleaseNotes.md`。

### 未修复

| 问题 | 状态 | 影响 |
|---|---|---|
| `dyn_ctx` 的 `lru_cache` | 未处理（D3 跳过）| key 是轮密钥元组（maxsize=64）、`_AFF_CACHE` key 是秘密派生 cols。时间面，非密码学泄漏；预热只能前移时刻、不消除 |
| 故障注入（最后 3 轮之外）| 部分缓解（E1）| v0.12.0.0 默认检测 R-2/R-1/R 三轮（R=14/15/16 各 200/200 检出），更早轮次不检出 |
| `open_` 的 tag 比较 | 未验证恒时 | 时间检验未见位置敏感性，但 8 次重复中显著性随机翻转（显著 3/8），**未检出 ≠ 已验证恒时** |
| 真实功耗 / EM 泄漏 | 未测量 | 需示波器 / EM 探针。恒时化消除的是数据相关内存索引，不是所有侧信道 |
| 真实 cache 行级攻击 | 未完整恢复 | 本机 aarch64 + 520.8 ns tick + PMU 未暴露。信号实测存在（单 j 命中组快 5.26 tick、16 位置 argmin 15/16） |
| 16 轮全空间特征簇带符号和 | 未求解 | 2048 个 0/1 掩码变量 + 每活跃盒 65025 个 LAT/DDT 系数 + 符号 SAT。**唯一硬路径缺口** |

### 口径提醒

- **16 轮单 trail 上界 2^-816（MILP gap=0）是必要条件 / 余量指标，不是安全证明。**
- 完整特征簇带符号和未精解，故不能声称「已证明安全」。
- 第三方合规认证（CAVP 类）短期内对自研算法不适用。

## 部署建议

### 必须做

1. **使用 v0.12.0.0 或更新版本**（v0.11.9.0 仍有上表残留问题；≤ v0.11.8.1 存在已确认泄漏）
2. **nonce 唯一性由会话层 / 持久化层保证**：`seal()` 本身不防重。
   用 `twill_session.Session` 或 `twill_persist.PersistentSession`；
   崩溃 / 回滚后必须重新初始化，否则 nonce 复用
3. **多机部署用 `twill_multinode.NodeRegistry`**：HKDF 派生的独立 nonce 前缀，保证全局唯一

### 抗侧信道场景

```python
import twill as T

# 默认已恒时（S 层 + P 层），无需改动
T.seal(key, nonce, pt, aad)

# 需要更高强度时叠加 bitsliced / ISW 掩码
T.seal(key, nonce, pt, aad, ct=True)              # bitsliced 32 路
T.seal(key, nonce, pt, aad, masked=2, rng=secrets) # ISW d=2（rng 须为密码学随机源）
```

注意 `ct=True` / `masked=d` 两条路径**只处理 S 层**，P 层恒时化由 `CT_PERMUTE_DEFAULT` 独立保证（v0.12.0.0 起 `masked=d` 路径的 P 层亦改为 oblivious gather，F1）。

### 明确不要

| 做法 | 原因 |
|---|---|
| `T.CT_PERMUTE_DEFAULT = False` | 回退查表 P 层，重新引入 128 KiB 秘密索引 |
| `T.CT_TABLE_DEFAULT = False` | 回退 `bytes.translate` S 层，重新引入数据相关索引 |
| 依赖 SIV 抵抗 nonce 重用 | SIV 在 2^64 条消息内有效（tag 128-bit 生日界），不是 nonce 唯一性的替代 |
| 把单 trail 上界当安全证明 | 2^-816 是必要条件，完整特征簇带符号和未精解 |

## 安全相关的测试

| 脚本 | 内容 |
|---|---|
| `tools/t01_correctness.py` | KAT、往返、三后端等价、AEAD 契约、篡改矩阵、域分离、动态层不变量（51 项）|
| `tools/t03_sidechannel.py` | 秘密索引静态审计、三级预言机、时间检验、TVLA 合成仿真 |
| `tools/t06b_paired.py` | 真实 cache 配对测量（本机不成立，根因已定位）|
| `tools/t07_fault.py` | 故障注入 DFA 求解 |
| `tools/t08_verify_fix.py` | 验证 v0.11.9.0 恒时 P 层确实消除了 v0.11.8.1 的漏洞 |
| `tools/t09_verify_v012.py` | 验证 v0.12.0.0 的 B/A2/C/E1/F1/F2/L1（新 KAT、恒时编排、故障检测、批量等价）|

复现：

```bash
cd tools
gcc -O2 -fPIC -shared -o libprobe3.so probe3.c
gcc -O2 -fPIC -shared -o libprobe_a64.so probe_a64.c
python3 t01_correctness.py
python3 t08_verify_fix.py
```
