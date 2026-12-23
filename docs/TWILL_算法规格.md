# TWILL-128 · 独立算法规格（v0.11.3 结构 + v0.12.0.0 派生修订，权威单份）

> 本文件把散在代码/清单里的口径集中为一份可直接实现的规格。与 `Code/twill.py`、
> `Code/twill_kat.txt` 一致；KAT 权威见 `Code/twill_kat.txt`。C 端 `Code/twill.c`
> 冻结于 **v0.11.2 LEGACY**，其 `twill_ref.h`/`twill_kat.h` 不代表本版 KAT。
>
> 历史：v10.4 规格描述的是静态 4×4 MDS + 静态 S0/S1（分支数 5）；
> v0.11.0 起换 16×16 Cauchy MDS + 动态 SBox，v0.11.2 折叠 PBox + 轻量参数，
> v0.11.3 加轮相关动态 PBox。**KAT 逐版不兼容，禁止混用旧向量。**

## 0. 版本与范围

| 项 | 值 |
|---|---|
| 名称 / TAG | TWILL（斜纹织纹）/ `TWILL-128-v1`（HKDF salt 前缀） |
| 分组 / 主密钥 | 128 bit / 256 bit |
| 轮数 / STIR | 16 / 6 |
| 首轮前置 P | `INITIAL_P=True`（白化后先进一次 P 层） |
| 实现语言 | **Python-only**（`twill.py`）；C 端 LEGACY 冻结 |

本文规定**裸分组函数 + CTR/HKDF/HMAC AEAD 封装**；会话层、nonce 持久化、多机分片属工程层，
见 `Docs/TWILL结构与校验清单.md`。侧信道/掩码原型见 `Code/twill_ct_masked.py`。

## 1. 字节序与状态

- 128-bit 状态视为大端整数 `x`；`b = x.to_bytes(16,"big")`，`b[4c+r] = state[r][c]`（列优先、4×4 字节矩阵）。
- 所有 hex 字段大端；密钥为 32 字节大端整数；nonce 12 字节。
- GF(2⁸) 模多项式 `0x11D`（x⁸+x⁴+x³+x²+1，**非** AES 的 0x11B）。

## 2. 密钥编排（含 SBox 故非线性）

```
rc_word(r,i) = c = (((r+1)*0x9E3779B9) XOR (i*0x85EBCA6B) XOR 0x243F6A88) & 2^32-1
               c = sub_word32(c) XOR rotl32(c,13)
               c XOR (((r<<16)|(i<<8)) & 2^32-1)
RC[r][i], r=0..16, i=0..7  ⇒ 136 个字全互异
sub_word32(x): 4 字节按 S0,S1,S0,S1 交替替换（基础盒作锚，避免与动态盒循环依赖）
_F(x,rc)    = rotl32(sub_word32(x),11) XOR rc
```

`key_schedule(master)`：`W[0..7]` 为 256-bit 主密钥的 8 个 32-bit 大端字；
对每个 `r=0..16`，先做 `STIR=6` 轮 `W[i] ^= _F(W[(i+1)%8], RC[r][(i+t)%8])`，
再输出 `rk[r] = W[0..3] XOR W[4..7]`（v0.12.0.0 A2：全 256-bit 折叠，原为
`rk[r] = W[0..3]`）。**先搅拌再输出**，故 `rk[0]` 也非线性；
256 个单 bit 主密钥差分下 `rk[0]` 差分全非零（v0.12.0.0 实测汉明重量均值 63.22 / min 47）。

## 3. 基础盒（编排锚 / LEGACY 分析口径）

```
make_sbox(e,b,COLS)[x] = affine(gf8_pow(x,e), COLS) XOR b
affine(x,COLS)        = XOR_{i: bit_i(x)=1} COLS[i]      # GF(2) 上 8×8 可逆矩阵
make_aff(seed)        = Random(seed).getrandbits(1) 生成下三角×上三角 ⇒ A, COLS, COLS_INV
```

| | e | b | seed | DDT | LAT max | 分量 ANF 次数 |
|---|---|---|---|---|---|---|
| S0 | 254 | 0x5A | 20261218 | 4 | 16 | 7 |
| S1 | 7 | 0x02 | 20261219 | 6 | 32 | 3 |

两表 0 个相同项、0 不动点、非 EA/CCZ 等价。

## 4. 动态 S 层（v0.11.1 起默认 `DYN_MODE="optimal"`）

**派生材料**（无循环依赖，与 `key_schedule` 解耦）：

```
# v0.12.0.0（B）起：与轮密钥解耦的密钥化派生
prk = HMAC-SHA256(key = b"TWILL-DYN-v1", msg = rk[r-1] || rk[r])
z_r = SHA256(prk || b"TWILL-DYN" || r || 0) || SHA256(prk || b"TWILL-DYN" || r || 1)   # 64 B
k1 = z[base], k2 = z[base+1], β = z[base+2], base = t*20
c1 = _aff_from_bits(z, (base+3)*8)      # 单位下三角 L × 单位上三角 U，GF(2) 必可逆
c2 = _aff_from_bits(z, (base+10)*8)
_gbit(z,k) = (z[k//8] >> (7-(k%8))) & 1
```

**optimal 模式（默认）**：

```
S_{r,t}(x) = affine( (x XOR k1)^254 , c1 ) XOR β
```

谱恒 **DDT 4 / LAT 16**（8-bit 理论最优），分量 ANF 最小次数 7，512+ 张实测逐轮逐密钥互异。
全枚举 128 个置换幂：DDT4/LAT16 的幂恰为 Frobenius 轨道
`{254,253,251,247,239,223,191,127}`，全部仿射等价于逆幂 ⇒
「谱最优」与「两盒不同代数结构」在幂函数族内**不可兼得**；动态化后等价类固定不再可被预计算利用。

**composite 模式（对照用，`DYN_MODE="composite"`）**：
`S = A2((A1((x^k1)^e1)^k2)^e2) ^ β`，`DYN_E=((254,127),(7,31))`，谱 DDT 10~16 / LAT 30~50。
该模式会退化 16 轮单 trail 到 2^-368.87 / 2^-544.00，**不用于默认配置**。

**织纹指派**：`assign(i,r) = WEAVE[(i + 4*(r mod 4)) mod 16]`，
`WEAVE[i]=1` 当 `((i%4)+(i//4))%4 ∈ {1,2}`。每轮恒定 8:8、4 图案周期；`1` ⇒ 用 `S_{r,1}`。
`sub_bytes(x,r,dc)` 对 16 个位置取对应动态盒（逆变换用同轮逆表）。

## 5. P 层：16×16 Cauchy MDS + 轮相关动态 PBox

### 5.1 Cauchy 系数（v0.11.2 轻量参数）

```
X_i = i                       (0..15)
Y   = [116,163,91,84,58,28,148,86,195,55,183,95,173,154,73,147]
MDS[i][j] = 1 / (X_i XOR Y[j])        # GF(2^8)/0x11D
MDS_INV   = MDS^{-1}
```

Cauchy 矩阵任意方阵子式非零 ⇒ `[I|MDS]` 生成 `[32,16,17]` MDS 码，**分支数 17**（16 字节状态理论顶）。
14400 个 2×2 子式全非奇异；正/逆 bit 级 XOR 门数 7992 / 8069（合计 16061，较旧 Y={16..31} −3.85%）。

### 5.2 Step A 折叠系数（静态层已折进 MDS）

```
MDS_FWD[i][j] = MDS[i][PBOX[j]]
MDS_BWD[i][j] = MDS_INV[PBOX[i]][j]
PBOX = [15,7,1,8,9,12,2,5,4,13,11,0,10,14,6,3]   # 单 16-循环、列完备
```

运行时**无独立 PBOX_INV 索引层**：`out[i] = XOR_j MDS_FWD[i][j] · in[j]`（静态口径，`dc=None`）。

### 5.3 Step B 轮相关动态 PBox（v0.11.3，独立新层）

```
prk    = HMAC-SHA256(key="TWILL-P-v1-DOMAIN", msg = rk[r-1] || rk[r])
         r=0 时 msg = rk[0] || rk[0]
stream = SHA256(prk || "TWILL-P" || r || ctr) 拼接 8192 B（ctr=0..255）
L[c][col] = (c+col) mod 4                    # 循环拉丁方 ⇒ 4 目标列覆盖全部 16 个 (源列,源行)
PB_r   = 按 Fisher-Yates（stream 驱动）洗源列后拼 4 个目标列，
         双筛「单 16-循环 + 列完备」，按 r 顺序会话级去重保证 17/17 互异
PBI_r[PB_r[j]] = j
```

**挂点**：`S_r` 之后、折叠 MDS 之前。

```
正向  P_r(x) = MDS_FWD · Q_r · x，   (Q_r·b)[j] = b[PB_r[j]]
      ⇒ out[i] = XOR_j MDS_FWD[i][j] · in[PB_r[j]]
逆向  P_r⁻¹(y) = Q_r⁻¹ · MDS_BWD · y，  out[i] = (MDS_BWD·y)[PBI_r[i]]
```

`PB`/`PBI` 覆盖 `r=0..16`（`P[0]` 显式用 r=0 派生，无例外轮）；
16 轮 × 32 B = 512 B，加 `P[0]` 共 544 B 会话级派生缓冲（非固化常量）。
乘表查找 256 次/块不变，门数与分支数 17 不变。

## 6. 轮函数与整体顺序（**易错点，实现必须逐条对齐**）

```
st = pt XOR rk[0]                         # ARK[0] 白化
if INITIAL_P: st = permute(st, r=0, dc)   # P[0]
for r = 1..16:
    st = sub_bytes(st, r=r, dc)           # S 层（动态盒 + 织纹）
    if r < 16: st = permute(st, r=r, dc)  # P 层（动态 PBox + 折叠 MDS），末轮不做
    st = st XOR rk[r]                     # ARK
return st
```

解密按严格逆序：先 XOR `rk[16]`、逆 S、`r=15..1` 依次 XOR `rk[r]` → `permute_inv(r)` → 逆 S，
最后 `permute_inv(r=0)` → XOR `rk[0]`。**`P⁻¹` 必须在 `ARK[0]⁻¹` 之前**（历史上出过真 bug）。

`dc = dyn_ctx(tuple(rk))` 带 `lru_cache`，内含每轮两张动态盒正/逆表与 17 组 `PB`/`PBI`。

## 7. AEAD 封装

```
CTR_MAX_BLOCKS = 2^32        # 32-bit counter，64 GiB/消息，超出显式拒绝不静默回绕
ctr_apply: keystream 块 = encrypt_block(nonce||counter32, enc_key)
km = hkdf(master, b"TWILL-128-v1" + nonce, b"enc/mac", 64)   # HKDF-SHA256 / RFC 5869
enc_key = km[:32]（作分组主密钥）, mac_key = km[32:64]
tag = HMAC-SHA256(mac_key, aad || ct)[:16]                  # encrypt-then-MAC
seal = ct || tag ; open_ 用 hmac.compare_digest 恒时比较
```

`NONCE_LEN=12`（96 bit）、`TAG_LEN=16`（128 bit）。认证优势
`≈ Adv_PRP(TWILL 分组函数) + 2^-128 + Adv_HMAC`，**nonce 唯一是硬前提**（`seal` 不防重，
会话层/持久化层负责）。AEAD 替换候选见 `Docs/TWILL_AEAD四选项量化.txt`。

## 8. 数值与验收判据

| 项 | 值 |
|---|---|
| 分支数 | **17**（理论顶）；2 轮窗口活跃盒 ≥17 |
| R1 / R2 活跃盒 | **16 / 16**（128 bit 只有 16 字节，单轮上限即 16） |
| 积分 Λ-set | R=1 全 16 字节平衡、**R=2 消失** |
| 16 轮最佳单 trail（MILP gap=0） | 线性/差分均 **2^-816**，活跃盒 136，`[16,1,16,1]`×4 |
| 雪崩 | 64.655/128（400 组） |
| 系数门数 | 正向 7992 / 合计 16061 |

⚠️ 单 trail 是**必要条件**，完整特征簇带符号和（盒级 MILP / 符号 SAT）未精解；
`d_reg=2049` 类代数结论基于半正则假设（乐观侧）。

## 9. KAT 口径与换参数必查条款

- KAT 权威：`Code/twill_kat.txt`，`python twill.py --kat` 应与之 diff 为空。
- v0.11.3 分组 KAT#2：`C=0D58F23DE498B89D42CACADB9C200970`。
- 任何下列改动**必须重固化 KAT、两端头/向量、分析报告与验收断言**：
  `Y16`、`MDS`/`MDS_FWD`/`MDS_BWD`、`PBOX`、`WEAVE`、`DYN_MODE`/`DYN_E`、
  `TWILL-P` 派生参数、`ROUNDS`、`STIR`、`RC`、HKDF salt / info、`TAG_LEN`/`NONCE_LEN`。
- 换参数后必跑：`twill_tests.py`、`twill_deep_tests.py`（含 J 节 Step B 断言）、
  `twill_v11_analysis.py`、`twill_v113_branch_b.py`、`twill_audit.py`。

## 10. LEGACY 边界

- `twill.c` / `twill_ref.h` / `twill_kat.h` / `twill_gen_headers.py` 冻结于 **v0.11.2**；
  `make check` 只验证 LEGACY C 端自检，不代表与 Python 端 KAT 一致。
- `twill_ct.c` / `twill_ttable.c` / `twill_simd.c` 及多数 `twill_*.py` 历史分析脚本
  带 `[LEGACY]` 标记，旧数字只适用于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
- 四份简介文档（`CHANGELOG.md` 等）冻结于 v10.3 原文，版本信息以各版 ReleaseNotes 为准。
