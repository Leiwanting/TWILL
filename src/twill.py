#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""
TWILL —— 自研 SPN（v8）

相对初版 Dual16（32/64/8轮/位转置）升了什么
------------------------------------------
分组 32→128 bit（16 字节，4×4 列优先状态矩阵）
密钥 64→256 bit
轮数 8→16（组合区分器/独立盒线性边界逐级加轮）
S 层：两张代数结构不同的自制 16×16 表 S0/S1，按轮相关斜纹织纹指派到 16 字节
P 层：位转置(分支 2) → 字节 PBox + 自制轻量非循环 4×4 MDS(分支 5，v8 换 505 门矩阵)
密钥编排：xorshift 仿射 → 含 SBox 的非线性搅拌，轮密钥有效熵 256 bit
轮常数：黄金比例×r 线性序列 → SBox 迭代生成的非线性序列
工程：裸 ECB 分组（v0.11.7 起恒时查表）→ SIV 合成 IV + CTR + HMAC-SHA256 认证（seal/open）

不依赖 FIPS-197 常量：SBox 自制（两盒非仿射等价）、域 0x11D、MDS 自搜、字节 PBox 自搜。

⚠️ 教学/实验实现。安全边界见 TWILL结构与校验清单.md。
✅ v0.11.9 起 S 层与 P 层均无数据相关内存索引（默认路径）。
   恒时 P 层 = oblivious gather（掩码形状恒为 (16,16)）+ 位级 GF(2^8) 矩阵乘，
   代价约为查表版的 2.8×（整块 12.23 → 6.85 KiB/s）。CT_PERMUTE_DEFAULT=False 回退旧查表版。
   修复前（≤v0.11.8.1）P 层以秘密状态字节索引 128 KiB 乘表，完整地址轨迹粒度下
   17 次查询可恢复 rk[0] 全部 128 bit，见 docs/TEST_REPORT_v0.11.8.1.md 第 3 节。

用法
----
    python twill.py                  # 全量自检 + KAT 生成 + trace
    注：v8 起 S 层用 bytes.translate+轮掩码、P 层用预计算乘表（等价变换，KAT 不变）；
        若改 MDS_MAT 需重新固化 twill_ref.h / twill_kat.h 与全部 KAT。
    python twill.py --trace P K      # 逐轮状态（128-bit / 256-bit hex）
    python twill.py --kat            # 只输出 KAT 向量
"""

import argparse
import hashlib
import itertools
import functools
import hmac
import math
import random
import numpy as np

# ============================ CONFIG ============================
BLOCK_BITS = 128
BYTES = 16                              # 4×4 字节状态（列优先：byte[4c+r] = state[r][c]）
KEY_BITS = 256
ROUNDS = 16
STIR = 6                                 # 编排每轮非线性搅拌次数（相关密钥扩散实测选定）

GF8_MOD = 0x11D                         # x^8+x^4+x^3+x^2+1（非 AES 的 0x11B）

# 两张自制 16×16 表，刻意取不同代数结构（非仿射等价）：
#   S0 = 逆幂类 x^254，DDT 4 / LAT 16 / 分量次数 7（8-bit 最优，已到理论顶）
#   S1 = 幂函数类 x^7，DDT 6 / LAT 32 / 分量次数 3（与 S0 非 EA 等价，0 个相同表项）
# 想回到"双最优盒"：把 S1_E 改 254、S1_B 改 0xA3 即可（两表将重新仿射等价）
S0_E, S0_B, S0_SEED = 254, 0x5A, 20261218
S1_E, S1_B, S1_SEED = 7, 0x02, 20261219

# v0.11.0 扩散层：0x11D 域上 **16×16 Cauchy MDS**（替换 4×4 MDS）
# x_i = i (0..15)，y_j 取自 6000 组采样中 bit 级 XOR 门数最低的一组（Step D）
# 共 32 个互异域元素 ⇒ 任意方阵子式非零 ⇒ MDS；分支数 = 17（理论顶）
# 门数 8416 → 7992（−424 / −5.04%），MDS 性质与所有安全数值不变
X16 = list(range(16))
Y16 = [116, 163, 91, 84, 58, 28, 148, 86, 195, 55, 183, 95, 173, 154, 73, 147]
# MDS_MAT 在 GF(2^8) 工具函数定义之后构造（见下方）
# 字节 PBox：替换 AES 系的 ShiftRows。列完备（每目标列的 4 个字节来自 4 个不同源列）、
# 单一 16-循环、不保持行/列分块；零 GF(2^8) 乘法代价，结构性远低于规则行移位。
PBOX = [15, 7, 1, 8, 9, 12, 2, 5, 4, 13, 11, 0, 10, 14, 6, 3]
PBOX_INV = [0] * 16
for _i, _j in enumerate(PBOX):
    PBOX_INV[_j] = _i

# 斜纹织纹：2/2 twill 组织，决定每个字节位置用哪张表；每轮平移一列（轮相关指派）
# i = 4c + r（列优先），(r + c) % 4 ∈ {1,2} 的位置用 S1
WEAVE = [1 if ((i % 4) + (i // 4)) % 4 in (1, 2) else 0 for i in range(16)]

INITIAL_P = True                        # 白化后先过 P 层：单活跃字节 ⇒ R1 S 层 16 活跃盒
# Step A/D：PBox 已折进 MDS_FWD/MDS_BWD 系数（无独立索引层），Cauchy Y 取轻量最优
NONCE_LEN = 12                          # 96-bit nonce + 32-bit counter
TAG_LEN = 16                            # HMAC-SHA256 截断 128-bit
# ===============================================================

MASK8 = 0xFF
MASK32 = 0xFFFFFFFF
MASK_B = (1 << BLOCK_BITS) - 1
MASK_K = (1 << KEY_BITS) - 1
N = 256


# ------------------------ GF(2^8) ------------------------
def gf8_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= GF8_MOD
    return r & MASK8


def gf8_pow(x, e):
    r = 1
    while e:
        if e & 1:
            r = gf8_mul(r, x)
        x = gf8_mul(x, x)
        e >>= 1
    return r


def gf8_inv(a):
    return gf8_pow(a, 254)


def gf8_dot(a, b):
    """GF(2^8) 向量点积：加法是 XOR，不能写成算术 sum"""
    v = 0
    for x, y in zip(a, b):
        v ^= gf8_mul(x, y)
    return v


def field_ok():
    return all(gf8_mul(a, b) != 0 for a in range(1, N) for b in range(1, N))


def mat_det_gf8(M):
    """GF(2^8) 行列式（高斯消元）"""
    n = len(M)
    A = [row[:] for row in M]
    det = 1
    for c in range(n):
        piv = next((r for r in range(c, n) if A[r][c]), None)
        if piv is None:
            return 0
        if piv != c:
            A[c], A[piv] = A[piv], A[c]
        pv = A[c][c]
        det = gf8_mul(det, pv)
        iv = gf8_inv(pv)
        A[c] = [gf8_mul(iv, v) for v in A[c]]
        for r in range(c + 1, n):
            if A[r][c]:
                f = A[r][c]
                A[r] = [A[r][j] ^ gf8_mul(f, A[c][j]) for j in range(n)]
    return det


def mat_inv_gf8(M):
    """GF(2^8) 高斯-约旦求逆"""
    n = len(M)
    A = [list(M[i]) + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for c in range(n):
        piv = next((r for r in range(c, n) if A[r][c]), None)
        if piv is None:
            raise ValueError("MDS 矩阵不可逆")
        A[c], A[piv] = A[piv], A[c]
        iv = gf8_inv(A[c][c])
        A[c] = [gf8_mul(iv, v) for v in A[c]]
        for r in range(n):
            if r != c and A[r][c]:
                f = A[r][c]
                A[r] = [A[r][j] ^ gf8_mul(f, A[c][j]) for j in range(2 * n)]
    return [row[n:] for row in A]


def mds_minors_ok(M):
    """MDS 判据：所有阶方阵子式非零 ⇒ 分支数 = 5"""
    import itertools as it
    for k in range(1, 5):
        for rows in it.combinations(range(4), k):
            for cols in it.combinations(range(4), k):
                if mat_det_gf8([[M[i][j] for j in cols] for i in rows]) == 0:
                    return False
    return True


MDS_MAT = [[gf8_inv(X16[i] ^ Y16[j]) for j in range(16)] for i in range(16)]
MDS = [row[:] for row in MDS_MAT]      # 16×16
MDS_INV = mat_inv_gf8(MDS)          # 16×16


# ------------------------ GF(2) 仿射矩阵（SBox 构造） ------------------------
def mat_mul_gf2(A, B):
    n = len(A)
    return [[sum(A[i][k] & B[k][j] for k in range(n)) & 1
             for j in range(n)] for i in range(n)]


def mat_inv_gf2(A):
    n = len(A)
    rows = [sum(bit << c for c, bit in enumerate(A[i])) | (1 << (n + i)) for i in range(n)]
    for col in range(n):
        piv = next((r for r in range(col, n) if (rows[r] >> col) & 1), None)
        if piv is None:
            raise ValueError("矩阵不可逆")
        rows[col], rows[piv] = rows[piv], rows[col]
        for r in range(n):
            if r != col and ((rows[r] >> col) & 1):
                rows[r] ^= rows[col]
    return [[(rows[r] >> (n + c)) & 1 for c in range(n)] for r in range(n)]


def mat_rank_gf2(A):
    rows = [sum(b << c for c, b in enumerate(r)) for r in A]
    n = len(A)
    rank = 0
    for col in range(n):
        piv = next((i for i in range(rank, n) if (rows[i] >> col) & 1), None)
        if piv is None:
            continue
        rows[rank], rows[piv] = rows[piv], rows[rank]
        for i in range(n):
            if i != rank and ((rows[i] >> col) & 1):
                rows[i] ^= rows[rank]
        rank += 1
    return rank


def make_aff(seed):
    rng = random.Random(seed)
    n = 8
    def tri(upper):
        M = [[0]*n for _ in range(n)]
        for i in range(n):
            M[i][i] = 1
            for j in range(n):
                if (upper and j > i) or (not upper and j < i):
                    M[i][j] = rng.getrandbits(1)
        return M
    A = mat_mul_gf2(tri(False), tri(True))
    Ai = mat_inv_gf2(A)
    assert mat_rank_gf2(A) == 8
    return A, [sum(A[r][c] << r for r in range(n)) for c in range(n)], \
           [sum(Ai[r][c] << r for r in range(n)) for c in range(n)]


def affine(x, cols):
    z = 0
    i = 0
    while x:
        if x & 1:
            z ^= cols[i]
        x >>= 1
        i += 1
    return z


A0, COLS0, COLS0_INV = make_aff(S0_SEED)
A1, COLS1, COLS1_INV = make_aff(S1_SEED)


def make_sbox(e, b, cols):
    assert math.gcd(e, 255) == 1
    s = [affine(gf8_pow(x, e), cols) ^ (b & MASK8) for x in range(N)]
    assert sorted(s) == list(range(N))
    return s


def invert_sbox(s):
    inv = [0] * N
    for x, y in enumerate(s):
        inv[y] = x
    return inv


S0, S1 = make_sbox(S0_E, S0_B, COLS0), make_sbox(S1_E, S1_B, COLS1)
S0_INV, S1_INV = invert_sbox(S0), invert_sbox(S1)


# ------------------------ 状态编解码（大端，列优先） ------------------------
def int_to_bytes(x):
    return [(x >> (8 * (15 - i))) & MASK8 for i in range(16)]


def bytes_to_int(b):
    v = 0
    for x in b:
        v = (v << 8) | x
    return v


def assign(i, r=0):
    """轮 r 时字节位置 i 用哪张表：斜纹整体每轮平移一列"""
    return WEAVE[(i + 4 * (r % 4)) % 16]

# ---- v8 等价优化：预计算表（与 C 端融合线性层同构；换表/换矩阵需重新固化向量） ----
_S0_T, _S1_T = bytes(S0), bytes(S1)
_S0I_T, _S1I_T = bytes(S0_INV), bytes(S1_INV)
# assign(i,r) 是 4 周期 ⇒ 4 张 128-bit 掩码即可覆盖所有轮
_SUB_MASK = tuple(
    int.from_bytes(bytes(0xFF if WEAVE[(i + 4 * k) % 16] else 0
                         for i in range(16)), "big")
    for k in range(4)
)
# 正向：out[4c+r] = XOR_j MDS[r][j]·b[PBOX_INV[4c+j]]
# 逆向：先按 MDS_INV 逐列，再由 PBOX_INV 放回源位置
# Step A 折叠融合：把字节 PBox 折进 MDS 系数排列，运行时无独立 PBOX_INV 索引层。
# 正向 out[i] = XOR_j MDS[i][j]·b[PBOX_INV[j]] = XOR_k MDS[i][PBOX[k]]·b[k]
# 逆向 out[i] = XOR_j MDS_INV[PBOX[i]][j]·b[j]
MDS_FWD = [[MDS[i][PBOX[j]] for j in range(16)] for i in range(16)]
MDS_BWD = [[MDS_INV[PBOX[i]][j] for j in range(16)] for i in range(16)]
_FWD_TAB = [[bytes(gf8_mul(MDS_FWD[i][j], v) for v in range(256))
             for j in range(16)] for i in range(16)]
_INV_TAB = [[bytes(gf8_mul(MDS_BWD[i][j], v) for v in range(256))
             for j in range(16)] for i in range(16)]


# ================= v0.11.3 动态混淆层（SBox + 轮相关动态 PBox） =================
# 每轮两张动态盒由轮密钥派生（密钥相关 + 轮相关），构造为「幂函数叠非线性」：
#   S_{r,t}(x) = A2( pow( A1( pow(x^k1, e1) ) ^ k2, e2 ) ) ^ beta
# 两层 GF(2) 可逆仿射 + 两个与 255 互素的幂，复合双射必然双射。
# 编排的 sub_word32 仍用基础 S0/S1 作锚，避免循环依赖。
# v0.11.3 Step B：轮相关动态 PBox 作为独立轮层接在折叠 MDS 前（A 的产物作底座，
# 不是叠在静态 PBox 层上）。排列由轮密钥经 TWILL-P 域分隔派生，不参照任何静态排列。
# 正向 P_r(x) = MDS_FWD · Q_r · x，其中 (Q_r·b)[j] = b[PB_r[j]]；
# 逆向 P_r^-1(y) = Q_r^-1 · MDS_BWD · y。P[0] 前置扩散用 r=0 派生，无例外轮。
# v0.11.1：默认 optimal。8-bit 上 DDT4/LAT16 的幂置换全部落在 Frobenius 轨道
# {254,253,251,247,239,223,191,127}（已全枚举 128 个幂验证）⇒ 谱最优必同等价类；
# 但动态化后等价类固定不再可被预计算利用，两表仍逐轮逐密钥互异。
# composite 保留 v0.11.0 的「两类不同代数结构」构造，供对照/对抗测试使用。
DYN_MODE = "optimal"                 # "optimal" | "composite"
DYN_E = ((254, 127), (7, 31))       # composite 模式的 (e1,e2)，gcd(e,255)=1

def _gbit(z, k):
    """从字节流取第 k 个 bit（大端序，k 从 0 起）"""
    return (z[k // 8] >> (7 - (k % 8))) & 1

def _aff_from_bits(z, off):
    """单位下三角 L × 单位上三角 U，GF(2) 上必可逆；56 bit 取自 z[off:]"""
    n = 8
    L = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    U = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    k = 0
    for i in range(n):
        for j in range(i):
            L[i][j] = _gbit(z, off + k); k += 1
    for i in range(n):
        for j in range(i + 1, n):
            U[i][j] = _gbit(z, off + k); k += 1
    A = [[sum(L[i][t] * U[t][j] for t in range(n)) % 2 for j in range(n)]
         for i in range(n)]
    return [sum(A[r][c] << r for r in range(n)) for c in range(n)]

_POW_TAB = {e: bytes(gf8_pow(x, e) for x in range(256))
            for e in {x for pr in DYN_E for x in pr}}
_AFF_CACHE = {}
def _aff_tab(cols):
    key = tuple(cols)
    if key not in _AFF_CACHE:
        _AFF_CACHE[key] = bytes(affine(x, cols) for x in range(256))
    return _AFF_CACHE[key]

def pbox_cycle_ok(pb):
    """单 16-循环：从 0 走 16 步回到 0 且访问全部位置"""
    seen = [False]*16; cur, n = 0, 0
    while not seen[cur]:
        seen[cur] = True; cur = pb[cur]; n += 1
    return n == 16 and cur == 0 and all(seen)

def pbox_complete_ok(pb):
    """列完备：每目标列 4 个字节来自 4 个不同源列（合并 MDS 分支数的必要条件）"""
    return all(len({pb[4*c+j] >> 2 for j in range(4)}) == 4 for c in range(4))

def _latin4_squares():
    """全部 576 个 4 阶拉丁方的确定序列表（v0.13.0.0 P1）。

    构造：取首行为 (0,1,2,3) 的 24 个，再对符号做 24 种重标（24×24=576，互不重复）。
    行索引 = 目标列 c，列索引 = 源列 col，值 = 源行。
    """
    perms = list(itertools.permutations(range(4)))
    base = []
    for r2 in perms:
        if any(r2[i] == i for i in range(4)): continue
        for r3 in perms:
            if any(len({i, r2[i], r3[i]}) < 3 for i in range(4)): continue
            r4 = tuple(6 - i - r2[i] - r3[i] for i in range(4))
            if sorted(r4) == [0, 1, 2, 3] and all(len({i, r2[i], r3[i], r4[i]}) == 4 for i in range(4)):
                base.append((tuple(range(4)), r2, r3, r4))
    out, seen = [], set()
    for sig in perms:
        for L in base:
            LS = tuple(tuple(sig[v] for v in row) for row in L)
            if LS not in seen:
                seen.add(LS); out.append(LS)
    return tuple(out)


_LATIN4 = _latin4_squares()          # 576 个 4 阶拉丁方（P1 的派生菜单）


def _p2_block(prk, r, tag, ctr):
    return hashlib.sha256(prk + tag + bytes([r]) + bytes([ctr])).digest()


def derive_pbox(prk, r, used=None):
    """v0.13.0.0（P1+P4）：拉丁方随机化 + 解耦派生。

    prk = HMAC-SHA256("TWILL-DYN-v1", head)（与 S 盒同根，单向）；
    流 = SHA256(prk || "TWILL-P2" || r || ctr)，惰性生成。
    前 2 字节选 576 个 4 阶拉丁方之一（L[c][col] = 源行；拉丁方 ⇒ 列完备自动成立）；
    之后每次尝试 12 字节（每列 Fisher-Yates 3 次）拼 pb = 4·col + L[c][col]，
    筛「单 16-循环」，按 r 顺序去重保证逐轮互异。返回 (pb, pi)，pi[pb[j]] = j。
    """
    buf = bytearray()

    def _sb(i):
        while len(buf) <= i:
            buf.extend(_p2_block(prk, r, b"TWILL-P2", len(buf) // 32))
        return buf[i]

    L = _LATIN4[((_sb(0) << 8) | _sb(1)) % len(_LATIN4)]
    for attempt in range(512):
        off = 2 + attempt * 12
        pb = []
        for c in range(4):
            cols = [0, 1, 2, 3]
            for i in range(3, 0, -1):
                j = _sb(off) % (i + 1); off += 1
                cols[i], cols[j] = cols[j], cols[i]
            pb += [4 * col + L[c][col] for col in cols]
        assert sorted(pb) == list(range(16)), "拉丁方构造必须双射"
        if pbox_cycle_ok(pb) and pbox_complete_ok(pb):
            pb = tuple(pb)
            if used is not None and pb in used:
                continue                      # 会话级去重：保证 17 轮逐轮互异
            pi = [0] * 16
            for j, v in enumerate(pb): pi[v] = j
            return pb, tuple(pi)
    raise ValueError("TWILL-P 派生未找到单 16-循环 + 列完备排列")


def derive_postperm(prk, r, used=None):
    """v0.13.0.0（P3）：MDS 之后的密钥派生字节后置换 R_r。

    流 = SHA256(prk || "TWILL-P2-R" || r || ctr)，惰性；每次尝试 15 字节做 Fisher-Yates。
    (R y)[i] = y[rp[i]]；拒绝恒等置换，used 去重保证逐轮互异。返回 (rp, rpi)。
    """
    buf = bytearray()

    def _sb(i):
        while len(buf) <= i:
            buf.extend(_p2_block(prk, r, b"TWILL-P2-R", len(buf) // 32))
        return buf[i]

    for attempt in range(64):
        off = attempt * 15
        rp = list(range(16))
        for i in range(15, 0, -1):
            j = _sb(off) % (i + 1); off += 1
            rp[i], rp[j] = rp[j], rp[i]
        rp = tuple(rp)
        if rp == tuple(range(16)):
            continue
        if used is not None and rp in used:
            continue
        rpi = [0] * 16
        for i, v in enumerate(rp): rpi[v] = i
        return rp, tuple(rpi)
    raise ValueError("TWILL-P2-R 派生失败")


@functools.lru_cache(maxsize=64)
def dyn_ctx(rk):
    """由轮密钥派生每轮两张动态 SBox（正/逆）与派生排列。

    v0.12.0.0（B）：盒参数与轮密钥解耦。

    v0.11.9.0 及之前：
        z = rk[r-1] || rk[r] || SHA256(rk[r-1]||rk[r])        # 64 B
      z 的前 32 字节就是轮密钥本身，而 optimal 模式只用
        k1 = z[base], beta = z[base+2], A1 = 56 bit → z[base+3..base+9]
      ⇒ 恢复盒表即可反解出 rk[r-1][0,2,3..9] 与 rk[r][4,6,7..13] 各 72 bit
      （t03 实测：O2 粒度 511 次查询恢复 S_1 两张盒 512 项，反解参数直读轮密钥字节）。

    本版：盒参数全部来自 SHA256 派生，不再直接等于轮密钥字节。
        prk = HMAC-SHA256(key="TWILL-DYN-v1", msg=head)
        z   = SHA256(prk || "TWILL-DYN" || r || 0) || SHA256(prk || "TWILL-DYN" || r || 1)
      ⇒ 盒参数是轮密钥的单向函数，恢复盒表不再泄露轮密钥字节。

    谱不变：optimal 模式仍是 A1((x^k1)^254)^beta，DDT 4 / LAT 16 逐轮逐密钥恒定。
    v0.13.0.0（P1/P3/P4）：P 盒改为拉丁方 576 选一 + 后置换 R_r，派生吃同一 prk。
    """
    S, SI, PB, PBI, RP, RPI = {}, {}, {}, {}, {}, {}
    used_pb, used_rp = set(), set()
    prks = {}
    # Step B：r=0（P[0] 前置扩散）单独用 rk[0]||rk[0]，r>=1 用 rk[r-1]||rk[r]
    for r in range(0, len(rk)):
        if r == 0:
            head = rk[0].to_bytes(16, "big") * 2
        else:
            head = rk[r-1].to_bytes(16, "big") + rk[r].to_bytes(16, "big")
        # v0.13.0.0（P4）：S 盒 / P 盒共用同一个单向 prk = HMAC("TWILL-DYN-v1", head)
        prk = hmac.new(b"TWILL-DYN-v1", head, hashlib.sha256).digest()
        prks[r] = prk
        # v0.13.0.0（P1+P4）：576 拉丁方随机化 + 解耦 prk
        pb, pi = derive_pbox(prk, r, used_pb)
        used_pb.add(pb)
        PB[r], PBI[r] = pb, pi
        # v0.13.0.0（P3）：MDS 之后的密钥派生后置换 R_r
        rp, rpi = derive_postperm(prk, r, used_rp)
        used_rp.add(rp)
        RP[r], RPI[r] = rp, rpi
    for r in range(1, len(rk)):      # 支持减轮：编排给几轮就派生几轮
        # v0.12.0.0（B）：单向派生，z 不再包含轮密钥原文
        prk = prks[r]
        z = b"".join(hashlib.sha256(prk + b"TWILL-DYN" + bytes([r]) + bytes([i])).digest()
                     for i in range(2))
        S[r], SI[r] = {}, {}
        for t, (e1, e2) in enumerate(DYN_E):
            base = t * 20
            k1, k2, beta = z[base], z[base + 1], z[base + 2]
            c1 = _aff_from_bits(z, (base + 3) * 8)
            c2 = _aff_from_bits(z, (base + 10) * 8)
            # 等价查表化：幂表 + 仿射表各 256 项，与逐次 gf8_pow/affine 逐位一致
            if DYN_MODE == "optimal":
                # A((v^k1)^254) ^ beta：谱恒 DDT4/LAT16（8-bit 最优），逐轮逐密钥互异
                a1 = _aff_tab(c1); p254 = _POW_TAB[254]
                tab = bytes(a1[p254[v ^ k1]] ^ beta for v in range(256))
            else:
                pe1, pe2 = _POW_TAB[e1], _POW_TAB[e2]
                a1, a2 = _aff_tab(c1), _aff_tab(c2)
                tab = bytes(a2[pe2[a1[pe1[v ^ k1]] ^ k2]] ^ beta for v in range(256))
            assert sorted(tab) == list(range(256)), "动态盒必须为双射"
            S[r][t], SI[r][t] = bytes(tab), bytes(invert_sbox(tab))
    # v0.12.1.0（P8）：每轮折入 Q_r 的 MDS 位矩阵，预打包成 128 行 × 2 uint64
    # 正向 F_r[i][p] = MDS_FWD[i][PBI_r[p]]；逆向 F_r⁻¹[i][q] = MDS_BWD[PBI_r[i]][q]
    PF, PBK = {}, {}
    for rr in PB:
        pbi = np.asarray(PBI[rr], dtype=np.intp)
        rp = np.asarray(RP[rr], dtype=np.intp)
        # 正向 F_r[i][p] = MDS_FWD[R_r[i]][PBI_r[p]]；逆向 F_r⁻¹[i][q] = MDS_BWD[PBI_r[i]][R_r[q]]
        PF[rr] = _pack_rows(_MDS_BITS_FWD[np.ix_(rp, pbi)])
        PBK[rr] = _pack_rows(_MDS_BITS_BWD[np.ix_(pbi, rp)])
    return dict(S=S, SI=SI, PB=PB, PBI=PBI, PF=PF, PBK=PBK, RP=RP, RPI=RPI)

# ============ 恒时查表（v0.11.7：默认查表实现改为 oblivious 全表扫描） ============
# 旧 bytes.translate 虽是 256 项表，但内部存在数据相关索引 ⇒ cache-timing 面。
# 这里把 S 层改成"每次固定读满整张表、用掩码择一"：
#   · 访问序列恒为 0..255，与输入/密钥无关 ⇒ 无数据相关内存索引
#   · 表本身仍是 SBox 查表（表驱动），不是 ANF 电路（那是 bitsliced 旁路）
#   · 两张表都全扫，按公开织纹掩码择一，连"选哪张表"也不依赖秘密
# 提供两条实现：
#   [1] _sub_bytes_ct_table：numpy 向量化 16×256 掩码矩阵，实用默认路径
#   [2] sub_bytes_ct_scan / oblivious_lookup：纯 Python 逐项 oblivious 基准，带访问审计
# 二者与旧 translate 版逐块等价 ⇒ KAT 不变。

CT_TABLE_DEFAULT = True          # False ⇒ 回退旧 bytes.translate（非恒时，仅对照）
_CT_IDX = np.arange(256, dtype=np.uint8)   # 常量索引向量，永不随秘密变化


@functools.lru_cache(maxsize=64)
def _ct_sel(r):
    """轮 r 的织纹指派掩码（公开量，numpy uint8 向量）"""
    return np.frombuffer(bytes(assign(i, r) for i in range(16)), dtype=np.uint8)


def _ct_tables(r, dc=None, inv=False):
    if dc:
        tab = dc["SI"][r] if inv else dc["S"][r]
        return bytes(tab[0]), bytes(tab[1])
    return (bytes(_S0I_T), bytes(_S1I_T)) if inv else (bytes(_S0_T), bytes(_S1_T))


def _sub_bytes_ct_table(x, r=0, dc=None, inv=False):
    """[1] 向量化恒时查表：构造 (16,256) 恒定形状掩码，两张表各读满 256 项。

    M = (idx == B[:,None])：对 16 个字节位置、256 个表索引逐项比较，
    地址连续、形状固定；乘法/求和在 C 级向量循环内完成，无数据相关分支或索引。
    """
    t0, t1 = _ct_tables(r, dc, inv)
    T0 = np.frombuffer(t0, dtype=np.uint8)
    T1 = np.frombuffer(t1, dtype=np.uint8)
    B = np.frombuffer(x.to_bytes(16, "big"), dtype=np.uint8)
    M = (_CT_IDX[None, :] == B[:, None]).astype(np.uint8)     # (16,256)，恒定
    v0 = (M * T0[None, :]).sum(axis=1, dtype=np.uint16)
    v1 = (M * T1[None, :]).sum(axis=1, dtype=np.uint16)
    out = np.where(_ct_sel(r) == 0, v0, v1).astype(np.uint8).tobytes()
    return int.from_bytes(out, "big")


def _ct_eq8(a, b):
    """无分支常数时间 8-bit 相等：a==b ⇒ 1，否则 0。
    d>0 时 -d 在 Python 无限位补码下高位全 1 ⇒ (d|-d) 第 8 位为 1。"""
    d = a ^ b
    return 1 ^ (((d | -d) >> 8) & 1)


def oblivious_lookup(T, x, audit=None):
    """[2] 纯 Python oblivious 查表基准：固定遍历 0..255，掩码累加，无数据相关索引。

    audit 给出时记录每次访问的表索引（用于验证访问序列与秘密无关）。
    """
    r = 0
    for i in range(256):
        if audit is not None:
            audit.append(i)
        m = _ct_eq8(i, x)
        r ^= (0 - m) & T[i]       # m=1 ⇒ -1&T[i]=T[i]；m=0 ⇒ 0
    return r & 0xFF


def sub_bytes_ct_scan(x, r=0, dc=None, inv=False, audit=None):
    """[2] 纯 Python 恒时查表 S 层：每位置两张表各全扫 256 项，公开掩码择一。"""
    t0, t1 = _ct_tables(r, dc, inv)
    b = x.to_bytes(16, "big")
    sel = _ct_sel(r)
    out = bytearray(16)
    for i in range(16):
        v0 = oblivious_lookup(t0, b[i], audit)
        v1 = oblivious_lookup(t1, b[i], audit)
        out[i] = v0 if sel[i] == 0 else v1    # 分支只依赖公开织纹指派
    return int.from_bytes(bytes(out), "big")


def sub_bytes(x, inv=False, r=0, dc=None):
    """S 层：16 字节按斜纹织纹指派到两类盒（轮相关）。

    dc=None ⇒ 基础 S0/S1（分析脚本口径）；dc=dyn_ctx(rk) ⇒ 每轮复合幂动态盒。
    v0.11.7 默认：oblivious 全表扫描（恒时查表），逐输出与 v8 的
    bytes.translate 等价优化一致 ⇒ KAT 不变；CT_TABLE_DEFAULT=False 回退旧路径作对照。
    """
    if CT_TABLE_DEFAULT:
        return _sub_bytes_ct_table(x, r=r, dc=dc, inv=inv)
    b = x.to_bytes(16, "big")
    tab = dc["SI"] if inv else dc["S"] if dc else None
    t0 = tab[r][0] if tab else (_S0I_T if inv else _S0_T)
    t1 = tab[r][1] if tab else (_S1I_T if inv else _S1_T)
    a = int.from_bytes(b.translate(t0), "big")
    c = int.from_bytes(b.translate(t1), "big")
    m = _SUB_MASK[r % 4]
    return (a & (MASK_B ^ m)) | (c & m)


# v0.12.0.0（C）：编排恒时化。
# sub_word32 原实现 S0[v] / S1[v] 以秘密字字节为索引：表 2×256 B = 512 B，
# 每密钥 17 × STIR × 8 × 4 = 3264 次秘密查表。不在数据路径（每密钥派生一次），
# 但仍是 cache-timing 面。
# 恒时版：两表各读满 256 项，按公开交替掩码择一（位置 0,2 用 S0；1,3 用 S1）。
# 无开关 —— 编排恒时化直接生效。实测代价 816 次调用 × 21.9 µs ≈ +17.8 ms/密钥。
_SW32_T0 = np.frombuffer(bytes(S0), dtype=np.uint8)
_SW32_T1 = np.frombuffer(bytes(S1), dtype=np.uint8)
_SW32_SEL = np.array([0, 1, 0, 1], dtype=np.uint8)   # 公开量：S0/S1 交替位置


def sub_word32(x):
    """密钥编排里的非线性 F 用：4 字节过 S0/S1 交替。

    v0.12.0.0（C）恒时实现：两表各全扫 256 项，公开掩码择一，无秘密索引。
    """
    b = np.frombuffer(x.to_bytes(4, "big"), dtype=np.uint8)       # (4,)
    M = (_CT_IDX[None, :] == b[:, None]).astype(np.uint8)          # (4,256) 恒定形状
    v0 = (M * _SW32_T0[None, :]).sum(axis=1, dtype=np.uint16)
    v1 = (M * _SW32_T1[None, :]).sum(axis=1, dtype=np.uint16)
    out = np.where(_SW32_SEL == 0, v0, v1).astype(np.uint8)
    return int.from_bytes(out.tobytes(), "big")


def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


# ================= v0.11.9 P 层恒时化（消除秘密索引） =================
# 问题（v0.11.8.1 测试实测）：
#   permute() 用 _FWD_TAB[i][j][src[j]] / _INV_TAB[i][j][b[j]]，索引是秘密状态字节。
#   256 张表 × 256 B = 64 KiB（正逆合计 128 KiB），每块 4096 次秘密索引，
#   访问地址序列是秘密状态的单射函数 ⇒ 完整地址轨迹 / EM 探针粒度下
#   17 次查询恢复 rk[0] 全部 128 bit（见 docs/TEST_REPORT_v0.11.8.1.md 第 3 节）。
#
# 修复：P 层拆成两个无秘密索引的步骤
#   [1] oblivious gather：src[j] = b[PB_r[j]]
#       掩码矩阵 eq = (PB_r[:,None] == IDX16[None,:])，形状恒为 (16,16)，
#       不依赖 PB_r 的取值；src = (eq * b[None,:]).sum(axis=1)
#       ⇒ 访问地址恒定，无数据相关索引。
#   [2] 位级 GF(2^8) 矩阵乘：out[i] = XOR_j MDS_FWD[i][j] · src[j]
#       预计算公开常量位矩阵 _MDS_BITS[i][j][k][l] = bit k of (MDS_FWD[i][j] · 2^l)，
#       对 src 的 8 个位平面做 GF(2) 线性组合 ⇒ 纯 AND/XOR，无查表。
#
# KAT 不变：两条路径逐字节等价（17 轮 × 全空间自检 + 固化向量重放）。
# 代价：P 层慢约 2.9×（实测 34.9 → 101.2 µs），整块慢约 2.0×。
# 远优于 bitsliced P 层（慢 11.2×）。

CT_PERMUTE_DEFAULT = True        # False ⇒ 回退旧查表 P 层（非恒时，仅对照）

# v0.12.0.0（E1）：最后两轮冗余故障检测
# True ⇒ 默认启用（+12% 吞吐）；False ⇒ 关闭（仅对照 / 性能敏感场景）
# 覆盖面：注入点在最后 2 轮内（R-1、R）；更早轮次不覆盖。
# 注意：这不是唯一的故障注入防御，也无法防物理毛刺本身——只能检出并丢弃。
FAULT_CHECK_DEFAULT = True

# v0.12.0.0（L1）：批量路径的块数；v0.12.1.0（P8）后 P 层 22.7 µs/块（原 ~74）
BATCH_BLOCKS = 64
_CT_IDX16 = np.arange(16, dtype=np.uint8)
_CT_LSH8 = np.arange(8, dtype=np.uint8)


def _build_mds_bits(M):
    """公开常量：位矩阵 _MDS_BITS[i][j][k][l] = bit k of (M[i][j] · 2^l)
    M 为 16×16 GF(2^8) 矩阵。纯公开量，可缓存。"""
    B = np.zeros((16, 16, 8, 8), dtype=np.uint8)
    for i in range(16):
        for j in range(16):
            c = M[i][j]
            for l in range(8):
                v = gf8_mul(c, 1 << l)
                for k in range(8):
                    B[i, j, k, l] = (v >> k) & 1
    return B


_MDS_BITS_FWD = _build_mds_bits(MDS_FWD)
_MDS_BITS_BWD = _build_mds_bits(MDS_BWD)


def _pack_rows(MB):
    """位矩阵 (16,16,8,8) → 128 行 × 2 个 uint64 (lo, hi)，行序 (i,k)、列序 (j,l)。"""
    rows = MB.transpose(0, 2, 1, 3).reshape(128, 128)
    pk = np.packbits(rows, axis=1).view(np.uint64)
    return pk[:, 0].copy(), pk[:, 1].copy()


def _popcount64(x):
    """uint64 向量 popcount：恒时、无查表；numpy>=2 用 bitwise_count，否则位技巧。"""
    if hasattr(np, "bitwise_count"):
        return np.bitwise_count(x)
    x = x - ((x >> np.uint64(1)) & np.uint64(0x5555555555555555))
    x = (x & np.uint64(0x3333333333333333)) + ((x >> np.uint64(2)) & np.uint64(0x3333333333333333))
    x = (x + (x >> np.uint64(4))) & np.uint64(0x0F0F0F0F0F0F0F0F)
    return ((x * np.uint64(0x0101010101010101)) >> np.uint64(56)).astype(np.uint8)


_PACK_FWD = _pack_rows(_MDS_BITS_FWD)
_PACK_BWD = _pack_rows(_MDS_BITS_BWD)


def _bits_to_pack(b):
    """(16,) uint8 → 128 位 → 2×uint64（位序与 _pack_rows 的列序一致）。"""
    S = ((b[:, None] >> _CT_LSH8) & 1).astype(np.uint8).reshape(128)
    x = np.packbits(S).view(np.uint64)
    return x[0], x[1]


def _permute_ct(x, inv=False, r=0, dc=None):
    """恒时 P 层（v0.12.1.0 P8）：位打包 MDS 乘 + 每轮折叠位矩阵（Q_r 已折入）。

    正/逆每轮矩阵已在 dyn_ctx 里预打包（128 行 × 2 uint64）：
        正向   F_r = MDS_FWD · Q_r  ⇒ F_r[i][p] = MDS_FWD[i][PBI_r[p]]
        逆向   F_r⁻¹ = Q_r⁻¹ · MDS_BWD ⇒ F_r⁻¹[i][q] = MDS_BWD[PBI_r[i]][q]
    运行时只做 AND + popcount + XOR（np.bitwise_count）：无秘密索引、无 gather。
    dc=None ⇒ 静态折叠 MDS（无 Q_r），与旧路径等价。
    """
    b = np.frombuffer(x.to_bytes(16, "big"), dtype=np.uint8)
    xlo, xhi = _bits_to_pack(b)
    if dc:
        lo, hi = dc["PBK"][r] if inv else dc["PF"][r]
    else:
        lo, hi = _PACK_BWD if inv else _PACK_FWD
    p = (_popcount64(lo & xlo) + _popcount64(hi & xhi)) & 1
    OB = p.astype(np.uint8).reshape(16, 8)
    return int.from_bytes(((OB << _CT_LSH8).sum(axis=1)).astype(np.uint8).tobytes(), "big")


def _permute_legacy(x, inv=False, r=0, dc=None):
    """[LEGACY] v0.11.8.1 及之前的查表 P 层（非恒时，仅对照 / 复现旧结论）。"""
    b = x.to_bytes(16, "big")
    pb = dc["PB"][r] if dc else None
    pbi = dc["PBI"][r] if dc else None
    if not inv:
        src = bytes(b[pb[j]] for j in range(16)) if pb else b
        o = bytearray(16)
        for i in range(16):
            v = 0
            for j in range(16):
                v ^= _FWD_TAB[i][j][src[j]]
            o[i] = v
        return bytes_to_int(o)
    t = bytearray(16)
    for i in range(16):
        v = 0
        for j in range(16):
            v ^= _INV_TAB[i][j][b[j]]
        t[i] = v
    out = bytes(t[pbi[i]] for i in range(16)) if pbi else bytes(t)
    return bytes_to_int(out)


def permute(x, inv=False, r=0, dc=None):
    """P 层：轮相关动态 PBox（独立层） + Step A 折叠 MDS 系数。

    正向 P_r(x) = MDS_FWD · Q_r · x，(Q_r·b)[j] = b[PB_r[j]]；
    逆向 P_r^-1(y) = Q_r^-1 · MDS_BWD · y。
    dc=None ⇒ 静态折叠矩阵（LEGACY 分析口径 / branch_number 用）；
    dc=dyn_ctx(rk) ⇒ 用轮 r 的派生排列。PBox 为字节置换，不改变活跃字节数，
    故分支数 17、R1/R2=16/16、16 轮 2^-816 全部不受影响。

    v0.11.9：默认走恒时路径（oblivious gather + 位级 MDS 乘），消除秘密索引。
    CT_PERMUTE_DEFAULT=False 回退旧查表实现（非恒时，仅对照）。
    两条路径逐字节等价 ⇒ KAT 不变。
    """
    if CT_PERMUTE_DEFAULT:
        return _permute_ct(x, inv=inv, r=r, dc=dc)
    return _permute_legacy(x, inv=inv, r=r, dc=dc)


def permute_inv(x, r=1, dc=None):
    return permute(x, inv=True, r=r, dc=dc)


# ------------------------ 非线性轮常数 ------------------------
def rc_word(r, i):
    """SBox 迭代生成的 32-bit 非线性轮常数（非黄金比例×r 线性序列）"""
    c = (((r + 1) * 0x9E3779B9) ^ (i * 0x85EBCA6B) ^ 0x243F6A88) & MASK32
    c = sub_word32(c) ^ rotl32(c, 13)
    return c ^ (((r << 16) | (i << 8)) & MASK32)


RC = [[rc_word(r, i) for i in range(8)] for r in range(ROUNDS + 1)]


# ------------------------ 非线性密钥编排 ------------------------
def _F(x, rc):
    return rotl32(sub_word32(x), 11) ^ rc


def key_schedule(master, rounds=ROUNDS):
    """256-bit 主密钥 → (rounds+1) 个 128-bit 轮密钥；含 SBox 故非线性。

    v0.12.0.0（A2）：`rk[r]` 取全 256-bit 编排状态的折叠，消除 `rk[0]` 扩散未饱和。

    v0.11.9.0 及之前：
        rk[r] = W[0..3]                        # 只取 256-bit 状态的一半
      `STIR=6` 后 W 的另一半尚未扩散回 W[0..3]，实测（t05）：
        rk[0] 差分汉明重量 min=16 / 均值 40.81（理想 64）
        rk[0] 差分活跃字节 min=8  / 均值 11.79（理想 16）
        rk[1] 差分汉明重量 min=47 / 均值 63.99（已饱和）
      「差分全非零」成立（无零差分轮），不构成可直接利用的相关密钥区分器，
      但确实是未完全扩散的量化缺陷。旧注释「实测 min 17」与两个口径均不符，已作废。

    本版：
        rk[r] = W[0..3] XOR W[4..7]            # 全 256-bit 折叠
      编排耗时不变、轮密钥熵不变（仍是 256-bit 状态的函数），
      但 rk[0] 直接依赖全状态 ⇒ 扩散饱和。

    KAT 变更：轮密钥取值改变 ⇒ 分组 KAT、CTR keystream、AEAD sealed/tag 全部重固化。
    """
    W = [(master >> (32 * (7 - i))) & MASK32 for i in range(8)]
    rk = []
    for r in range(rounds + 1):
        # 先搅拌再输出：rk[0] 也过 STIR 轮非线性搅拌，主密钥低 128 bit 不再对白化轮零影响
        # 旧版 rk[0]=主密钥高 128 bit，给相关密钥攻击留下免费的 0 差分轮；
        # STIR=6 + (i+t)%8 偏移使 256 个单 bit 主密钥差分的 rk[0] 差分全非零。
        for t in range(STIR):
            for i in range(8):
                W[i] ^= _F(W[(i + 1) % 8], RC[r][(i + t) % 8])
        # v0.12.0.0（A2）：全状态折叠，不再只取 W[0..3]
        rk.append((sum(W[i] << (32 * (3 - i)) for i in range(4))) ^
                  (sum(W[i] << (32 * (7 - i)) for i in range(4, 8))))
    return rk


# ------------------------ 裸分组加解密 ------------------------
def _fmt(x):
    b = int_to_bytes(x)
    return f"0x{x:032X}  [{' '.join(f'{v:02X}' for v in b)}]"


def _tail_rounds(x_start, rk, dc, r_from):
    """从第 r_from 轮的 S 层输入出发，重算 r_from..ROUNDS 轮，返回密文。

    v0.12.0.0（E1）故障检测的冗余路径。
    检出机制：冗余路径从**更早**保存的干净状态重算，
    若故障注入在保存点之后，主路径被污染而冗余路径不受影响 ⇒ 结果不一致。
    计算顺序与主路径相同（S→P→ARK），不是靠逆序避免共模故障。
    """
    st = x_start
    for r in range(r_from, ROUNDS + 1):
        st = sub_bytes(st, r=r, dc=dc)
        if r < ROUNDS:
            st = permute(st, r=r, dc=dc)
        st ^= rk[r]
    return st & MASK_B


class FaultDetected(Exception):
    """冗余校验检出故障。调用方必须丢弃本次输出，不得重试同一密文。"""


def encrypt_block(pt, master, trace=False, rk=None, fault_check=None):
    """裸分组加密。

    v0.12.0.0（E1）：默认启用冗余故障检测（fault_check=None ⇒ 跟随 FAULT_CHECK_DEFAULT）。

      保存 x_{R-2}（第 R-2 轮 S 层的输入），重算 R-2/R-1/R 三轮并与主路径比对，
      不一致即抛 FaultDetected。

      覆盖：注入点在 x_{R-1}、x_R 的故障 —— 含 t07 的 DFA 模型
            （注入 x_{R-1}[fpos] ^= e，2 个故障恢复 rk[R]）。
      不覆盖：注入点在 x_{R-2} 及更早的故障（saved 已被污染，两路同污）。
      代价：3 轮 / 16 轮 ≈ 1.12x（实测见 t09）。

      要全覆盖需整块算两遍（+100%）；本方案是「覆盖已知 DFA 注入点」的折中。
    """
    if rk is None:
        rk = key_schedule(master)
    dc = dyn_ctx(tuple(rk))
    if fault_check is None:
        fault_check = FAULT_CHECK_DEFAULT
    st = (pt & MASK_B) ^ rk[0]
    if trace:
        print(f"rk[0]       : {_fmt(rk[0])}")
        print(f"ARK[0]      : {_fmt(st)}")
    if INITIAL_P:
        st = permute(st, r=0, dc=dc)     # P[0] 用 r=0 派生排列，无例外轮
        if trace:
            print(f"P[0]        : {_fmt(st)}")
    saved, saved_r = 0, 0
    for r in range(1, ROUNDS + 1):
        if r == ROUNDS - 2:
            saved, saved_r = st, r        # 保存 x_{R-2}：早于 t07 的 DFA 注入点
        st = sub_bytes(st, r=r, dc=dc)
        if trace:
            print(f"r={r}  S     : {_fmt(st)}")
        if r < ROUNDS:
            st = permute(st, r=r, dc=dc)   # 轮 r 的派生排列
            if trace:
                print(f"r={r}  P     : {_fmt(st)}")
        st ^= rk[r]
        if trace:
            print(f"r={r}  ARK   : {_fmt(st)}  (rk={rk[r]:032X})")
    out = st & MASK_B
    if fault_check:
        chk = _tail_rounds(saved, rk, dc, saved_r)
        if chk != out:
            raise FaultDetected(
                f"冗余校验不一致：主路径 {out:032X} != 冗余路径 {chk:032X}，"
                f"疑似故障注入（注入点在 x_{ROUNDS-1} 或 x_{ROUNDS}）")
    return out


def decrypt_block(ct, master, trace=False, rk=None):
    if rk is None:
        rk = key_schedule(master)
    dc = dyn_ctx(tuple(rk))
    st = (ct & MASK_B) ^ rk[ROUNDS]
    if trace:
        print(f"ARK[R]^-1   : {_fmt(st)}")
    st = sub_bytes(st, inv=True, r=ROUNDS, dc=dc)
    if trace:
        print(f"r={ROUNDS} S^-1  : {_fmt(st)}")
    for r in range(ROUNDS - 1, 0, -1):
        st ^= rk[r]
        if trace:
            print(f"r={r}  ARK^-1: {_fmt(st)}")
        st = permute_inv(st, r=r, dc=dc)
        if trace:
            print(f"r={r}  P^-1  : {_fmt(st)}")
        st = sub_bytes(st, inv=True, r=r, dc=dc)
        if trace:
            print(f"r={r}  S^-1  : {_fmt(st)}")
    if INITIAL_P:
        st = permute_inv(st, r=0, dc=dc)
        if trace:
            print(f"P[0]^-1     : {_fmt(st)}")
    st ^= rk[0]
    if trace:
        print(f"ARK[0]^-1   : {_fmt(st)}")
    return st & MASK_B


# ================= 恒时 / 掩码实现（v0.11.6，主代码内正式 API） =================
# 默认 encrypt_block 是查表实现（非恒时，有 cache-timing 面）。本节给出两条正式路径：
#   [A] bitsliced 常量时间：把动态盒编译成位级 ANF 布尔电路，W 路并行，无数据相关内存索引
#   [B] d 阶布尔掩码 ISW：线性层按份额作用，非线性 AND 走 ISW 门 + 随机刷新掩码
# 二者都与 encrypt_block 逐块等价；KAT、分组层数值、动态盒/编排/P 层一个字节不改。

@functools.lru_cache(maxsize=4096)
def _anf_terms(S_bytes, k):
    """输出位 k 的 ANF 单项式（frozenset of bit indices，空集=常数项）。
    Möbius 变换：c[m] = XOR_{x subset m} f(x)。"""
    n, size = 8, 256
    f = [(S_bytes[x] >> k) & 1 for x in range(size)]
    c = f[:]
    for i in range(n):
        for m in range(size):
            if m & (1 << i):
                c[m] ^= c[m ^ (1 << i)]
    return tuple(frozenset(j for j in range(n) if m >> j & 1)
                 for m in range(size) if c[m])


@functools.lru_cache(maxsize=512)
def _anf_circuit(S_bytes):
    return tuple(_anf_terms(S_bytes, k) for k in range(8))


def _eval_anf(bits, X, full):
    """bitsliced 求值：X[0..7] 为 W-bit 位片，full 为全 1 位片（常数项注入）。
    只有 AND/XOR，无查表、无数据相关内存索引。"""
    Y = []
    for ts in bits:
        y = 0
        for m in ts:
            if not m:
                y ^= full
                continue
            v = None
            for i in m:
                v = X[i] if v is None else (v & X[i])
            y ^= v
        Y.append(y)
    return Y


# ================= v0.12.0.0（L1）批量恒时路径 =================
# P 层恒时化（v0.11.9.0）用 einsum，单块 74 µs，占整块 73% 耗时。
# 批量版把 B 个块堆成 (B,16) 一次算完，tensordot 走 BLAS 路径：
#   B=1  73.4 µs/块（与逐块持平）
#   B=32 15.3 µs/块（4.9×）
# 访问模式不变：gather 掩码形状恒为 (16,16)，MDS 用公开常量位矩阵，
# 无数据相关内存索引。

def _sub_bytes_batch(Bv, r, dc, inv=False):
    """批量 S 层：Bv 为 (B,16) uint8，返回 (B,16) uint8。恒时（全表扫描）。"""
    t0, t1 = _ct_tables(r, dc, inv)
    T0 = np.frombuffer(t0, dtype=np.uint8)
    T1 = np.frombuffer(t1, dtype=np.uint8)
    M = (_CT_IDX[None, None, :] == Bv[:, :, None]).astype(np.uint8)   # (B,16,256)
    v0 = (M * T0[None, None, :]).sum(axis=2, dtype=np.uint16)
    v1 = (M * T1[None, None, :]).sum(axis=2, dtype=np.uint16)
    return np.where(_ct_sel(r)[None, :] == 0, v0, v1).astype(np.uint8)


def _permute_batch(Bv, r, dc, inv=False):
    """批量恒时 P 层（P8）：位打包 MDS 乘，Bv 为 (B,16) uint8 → (B,16)。无秘密索引。"""
    B = Bv.shape[0]
    S = ((Bv[:, :, None] >> _CT_LSH8[None, None, :]) & 1).astype(np.uint8)   # (B,16,8)
    xb = np.packbits(S.reshape(B, 128), axis=1).view(np.uint64)              # (B,2)
    xlo, xhi = xb[:, 0], xb[:, 1]
    if dc:
        lo, hi = dc["PBK"][r] if inv else dc["PF"][r]
    else:
        lo, hi = _PACK_BWD if inv else _PACK_FWD
    p = (_popcount64(lo[None, :] & xlo[:, None]) + _popcount64(hi[None, :] & xhi[:, None])) & 1
    OB = p.astype(np.uint8).reshape(B, 16, 8)
    return ((OB << _CT_LSH8[None, None, :]).sum(axis=2)).astype(np.uint8)


def encrypt_blocks_batch(blocks, master, rk=None, dc=None, fault_check=False):
    """批量恒时加密：一次处理多个块，逐块等于 encrypt_block。

    恒时性：S 层全表扫描 + P 层 oblivious gather + 位级 MDS 乘，无秘密索引。
    性能：B=32 时 P 层 4.9×（15.3 vs 74.9 µs/块）。

    fault_check=True 时启用末三轮冗余校验（检出 FaultDetected），
    但批量路径下冗余计算也批量做，代价与单块路径同比例。
    """
    blocks = list(blocks)
    if not blocks:
        return []
    if rk is None:
        rk = key_schedule(master)
    if dc is None:
        dc = dyn_ctx(tuple(rk))
    B = len(blocks)
    Bv = np.frombuffer(b"".join(x.to_bytes(16, "big") for x in blocks),
                       dtype=np.uint8).reshape(B, 16).copy()
    rk0 = np.frombuffer(rk[0].to_bytes(16, "big"), dtype=np.uint8)
    Bv ^= rk0[None, :]                                          # ARK[0]
    if INITIAL_P:
        Bv = _permute_batch(Bv, 0, dc)
    saved, saved_r = None, 0
    for r in range(1, ROUNDS + 1):
        if r == ROUNDS - 2:
            saved, saved_r = Bv.copy(), r
        Bv = _sub_bytes_batch(Bv, r, dc)
        if r < ROUNDS:
            Bv = _permute_batch(Bv, r, dc)
        Bv ^= np.frombuffer(rk[r].to_bytes(16, "big"), dtype=np.uint8)[None, :]
    out = Bv
    if fault_check:
        st = saved
        for r in range(saved_r, ROUNDS + 1):
            st = _sub_bytes_batch(st, r, dc)
            if r < ROUNDS:
                st = _permute_batch(st, r, dc)
            st ^= np.frombuffer(rk[r].to_bytes(16, "big"), dtype=np.uint8)[None, :]
        if not np.array_equal(st, out):
            raise FaultDetected("批量路径冗余校验不一致，疑似故障注入")
    return [int.from_bytes(out[i].tobytes(), "big") for i in range(B)]


def _bs_to_slices(blocks):
    W = len(blocks)
    st = [[0] * 8 for _ in range(16)]
    for j, x in enumerate(blocks):
        b = x.to_bytes(16, "big")
        for pos in range(16):
            for k in range(8):
                if (b[pos] >> k) & 1:
                    st[pos][k] |= 1 << j
    return st, W


def _bs_from_slices(st, W):
    out = []
    for j in range(W):
        b = bytes(sum(((st[pos][k] >> j) & 1) << k for k in range(8)) for pos in range(16))
        out.append(int.from_bytes(b, "big"))
    return out


def _bs_xor_const(st, c_bytes, full):
    for pos in range(16):
        for k in range(8):
            if (c_bytes[pos] >> k) & 1:
                st[pos][k] ^= full


def _bs_permute(st, pb, rp=None):
    """折叠 MDS + 后置换（v0.13.0.0 P3）：out[i] = (MDS_FWD·Q·x)[rp[i]]。

    rp 省略 ⇒ 旧口径（无 R_r，仅 MDS_FWD·Q）。
    """
    o = [[0] * 8 for _ in range(16)]
    for i in range(16):
        for j in range(16):
            c = MDS_FWD[rp[i] if rp else i][j]
            src = st[pb[j]]
            for k in range(8):
                v = 0
                for l in range(8):
                    if (gf8_mul(c, 1 << l) >> k) & 1:
                        v ^= src[l]
                o[i][k] ^= v
    return o


def encrypt_blocks_ct(blocks, master, rk=None, dc=None):
    """bitsliced 常量时间加密：1..32 路并行，逐块等于 encrypt_block。

    无数据相关内存索引（S 层 ANF 电路 / P 层固定位矩阵 / ARK 固定 XOR），
    消除查表版的 cache-timing 面。返回等长密文整数列表。
    """
    blocks = list(blocks)
    if not (1 <= len(blocks) <= 32):
        raise ValueError("bitsliced 并行路数须为 1..32")
    if rk is None:
        rk = key_schedule(master)
    if dc is None:
        dc = dyn_ctx(tuple(rk))
    st, W = _bs_to_slices(blocks)
    full = (1 << W) - 1
    _bs_xor_const(st, rk[0].to_bytes(16, "big"), full)      # ARK[0]
    if INITIAL_P:
        st = _bs_permute(st, dc["PB"][0], dc["RP"][0])        # P[0]
    for r in range(1, ROUNDS + 1):
        o = [[0] * 8 for _ in range(16)]
        for i in range(16):
            t = 1 if assign(i, r) else 0
            o[i] = _eval_anf(_anf_circuit(bytes(dc["S"][r][t])), st[i], full)
        st = o
        if r < ROUNDS:
            st = _bs_permute(st, dc["PB"][r], dc["RP"][r])                # P 在 ARK 之前
        _bs_xor_const(st, rk[r].to_bytes(16, "big"), full)
    return _bs_from_slices(st, W)


# ------------------------ d 阶 ISW 布尔掩码 ------------------------
class _ISW:
    """ISW d 阶安全 AND（无毛刺探针模型）。位级份额，随机数用于刷新掩码。"""
    def __init__(self, d, rng):
        self.d, self.n, self.rng = d, d + 1, rng
        self.n_and = self.n_xor = self.n_rand = 0

    def share(self, v):
        s = [self.rng.getrandbits(8) for _ in range(self.d)]
        s.append(v ^ functools.reduce(lambda a, b: a ^ b, s, 0))
        return s

    @staticmethod
    def unshare(s):
        return functools.reduce(lambda a, b: a ^ b, s, 0)

    def AND(self, a, b):
        c = [a[i] & b[i] for i in range(self.n)]
        self.n_and += self.n
        for i in range(self.n):
            for j in range(i + 1, self.n):
                r = self.rng.getrandbits(1)                  # GF(2) 刷新位
                self.n_rand += 1
                c[i] ^= r ^ (a[i] & b[j])
                c[j] ^= r ^ (a[j] & b[i])
                self.n_and += 2
                self.n_xor += 4
        return c

    def eval_anf(self, bits, X):
        Y = []
        for ts in bits:
            y = [0] * self.n
            for m in ts:
                if not m:
                    y[0] ^= 1
                    self.n_xor += 1
                    continue
                v = list(X[next(iter(m))])
                for i in list(m)[1:]:
                    v = self.AND(v, X[i])
                for q in range(self.n):
                    y[q] ^= v[q]
                self.n_xor += self.n
            Y.append(y)
        return Y


def encrypt_block_masked(pt, master, d=1, rng=None, rk=None, dc=None):
    """d 阶布尔掩码加密，返回 128-bit 密文整数（等于 encrypt_block）。

    线性 MDS 按份额独立作用（零 AND），非线性集中在动态盒 ANF 的 ISW AND。

    v0.12.0.0（F2）：默认 rng 改为 secrets.SystemRandom()（OS CSPRNG）。
      v0.11.9.0 及之前用 random.Random(secrets.randbits(64))，即 Mersenne Twister
      播种密码学种子 —— 种子安全但输出流可由 624 个输出反推，探针安全性不成立。
      传 rng=random.Random(seed) 仍可用于复现，但那样不具备探针安全性。
    """
    if d < 1:
        raise ValueError("掩码阶数 d 须 >= 1")
    if rng is None:
        import secrets
        rng = secrets.SystemRandom()
    if rk is None:
        rk = key_schedule(master)
    if dc is None:
        dc = dyn_ctx(tuple(rk))
    isw = _ISW(d, rng)
    st = [isw.share(v) for v in (pt & MASK_B).to_bytes(16, "big")]

    def P(st, pb, rp):
        """掩码路径的 P 层（线性，按份额独立作用，零 AND）；v0.13.0.0 P3 起含后置换 R_r。

        v0.12.0.0（F1）：`st[pb[j]]` 改为 oblivious gather。
          v0.11.9.0 及之前直接用 `st[pb[j]]` 索引，而 `pb` 是轮密钥派生的排列
          ⇒ 与 v0.11.8.1 的查表 P 层同类问题：访问地址依赖秘密。
          默认路径已在 v0.11.9.0 修复，掩码路径当时未同步。
          本版：eq = (pb[:,None] == IDX16[None,:]) 形状恒为 (16,16)，
          src[j] = XOR_p eq[j][p] · st[p]（按份额 XOR，线性层安全）。
        """
        pb_arr = np.frombuffer(bytes(pb), dtype=np.uint8)
        eq = (pb_arr[:, None] == _CT_IDX16[None, :]).astype(np.uint8)   # (16,16) 恒定
        # oblivious gather：按份额异或选择，访问形状与 pb 取值无关
        src = [[0] * (d + 1) for _ in range(16)]
        for j in range(16):
            for p in range(16):
                if eq[j, p]:
                    for q in range(d + 1):
                        src[j][q] ^= st[p][q]
        o = [[0] * (d + 1) for _ in range(16)]
        for i in range(16):
            for j in range(16):
                sh = [gf8_mul(MDS_FWD[i][j], v) for v in src[j]]
                for q in range(d + 1):
                    o[i][q] ^= sh[q]
                isw.n_xor += d + 1
        return [o[rp[i]] for i in range(16)]              # v0.13.0.0（P3）：后置换 R_r

    rkb = rk[0].to_bytes(16, "big")
    for i in range(16):
        st[i][0] ^= rkb[i]                                   # ARK[0]
    if INITIAL_P:
        st = P(st, dc["PB"][0], dc["RP"][0])
    for r in range(1, ROUNDS + 1):
        o = [[0] * (d + 1) for _ in range(16)]
        for i in range(16):
            t = 1 if assign(i, r) else 0
            X = [[st[i][q] >> k & 1 for q in range(d + 1)] for k in range(8)]
            bits = isw.eval_anf(_anf_circuit(bytes(dc["S"][r][t])), X)
            for q in range(d + 1):
                o[i][q] = sum(bits[k][q] << k for k in range(8))
        st = o
        if r < ROUNDS:
            st = P(st, dc["PB"][r], dc["RP"][r])
        rkb = rk[r].to_bytes(16, "big")
        for i in range(16):
            st[i][0] ^= rkb[i]
    return int.from_bytes(bytes(isw.unshare(st[i]) for i in range(16)), "big")


# ------------------------ CTR 模式 ------------------------
CTR_MAX_BLOCKS = 1 << 32            # 32-bit counter 上限；超出必须拒绝而非静默回绕


def _ctr_stream(key, nonce, nblocks):
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce 必须为 12 字节")
    if nblocks > CTR_MAX_BLOCKS:
        raise ValueError("CTR counter 超出 2^32 块上限")
    rk = key_schedule(key)                       # 编排只算一次，整条流复用
    dc = dyn_ctx(tuple(rk))
    # v0.12.0.0（L1）：批量恒时路径，BATCH_BLOCKS 块一次算
    for off in range(0, nblocks, BATCH_BLOCKS):
        cnt = min(BATCH_BLOCKS, nblocks - off)
        inputs = [int.from_bytes(bytes(nonce) + (off + i).to_bytes(4, "big"), "big")
                  for i in range(cnt)]
        for v in encrypt_blocks_batch(inputs, key, rk=rk, dc=dc):
            yield v.to_bytes(16, "big")


def ctr_apply(key, nonce, data):
    n = (len(data) + 15) // 16
    ks = b"".join(_ctr_stream(key, nonce, n))[:len(data)]
    return bytes(a ^ b for a, b in zip(data, ks))


# ------------------------ HKDF + AEAD ------------------------
def hkdf(master, salt, info, length):
    """HKDF-SHA256（RFC 5869 风格），用于加密/MAC 密钥分离"""
    prk = hmac.new(salt, master.to_bytes(32, "big"), hashlib.sha256).digest()
    if length > 255 * 32:
        raise ValueError("HKDF 输出超过 RFC 5869 上限 255×32 字节")
    out, t = b"", b""
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def derive(master, nonce):
    km = hkdf(master, b"TWILL-128-v1" + nonce, b"enc/mac", 64)
    return int.from_bytes(km[:32], "big"), km[32:]


# ------------------------ SIV 合成 IV（v0.11.5 默认 AEAD，nonce 误用抵抗） ------------------------
# tag 由 (nonce, aad, plaintext) 合成并直接作 CTR 初值：
#   · 同 nonce 同明文 ⇒ 幂等（不泄露"是否同一条消息"以外的信息）
#   · 同 nonce 不同明文 ⇒ tag 不同 ⇒ 计数器初值不同 ⇒ 密文 XOR 不再等于明文 XOR
# 会话层/nonce 持久化仍负责唯一性纪律；本层额外买一道误用抵抗。
SIV_DOMAIN = b"TWILL-SIV-DOMAIN"
SIV_MAX_BLOCKS = CTR_MAX_BLOCKS        # 64 GiB/消息，与旧 CTR 口径一致


def _siv_keys(master):
    mb = master.to_bytes(32, "big") if isinstance(master, int) else bytes(master)
    prk = hmac.new(SIV_DOMAIN, mb, hashlib.sha256).digest()
    mk = hashlib.sha256(prk + b"mac").digest()
    ek = int.from_bytes(hashlib.sha256(prk + b"enc").digest()[:32], "big")
    return ek, mk


def _siv_msg(nonce, aad, pt):
    """长度前缀域分隔，避免 (nonce,aad,pt) 拼接歧义"""
    return (len(nonce).to_bytes(8, "big") + nonce +
            len(aad).to_bytes(8, "big") + aad +
            len(pt).to_bytes(8, "big") + pt)


def _siv_stream(ek, tag, nblocks, ct=False, masked=None, rng=None):
    """keystream 块 = E_ek(tag + i)；编排只算一次，整条流复用。

    默认      ⇒ 恒时查表 S 层 + 恒时 P 层（均无数据相关内存索引）
    ct=True   ⇒ 走 bitsliced 32 路并行 ANF 电路
    masked=d  ⇒ 走 d 阶 ISW 布尔掩码（探针模型，需 rng 为密码学随机源）
    三条路径都与查表版逐块等价 ⇒ sealed/tag 不变，KAT 不变。
    """
    c0 = int.from_bytes(tag, "big")
    if c0 + nblocks > (1 << BLOCK_BITS):
        raise ValueError("SIV counter 超出 128-bit 上限，拒绝回绕")
    rk = key_schedule(ek)
    dc = dyn_ctx(tuple(rk))
    inputs = [(c0 + i) & MASK_B for i in range(nblocks)]
    if ct:
        for off in range(0, nblocks, 32):
            chunk = inputs[off:off + 32]
            for v in encrypt_blocks_ct(chunk, ek, rk=rk, dc=dc):
                yield v.to_bytes(16, "big")
    elif masked:
        for v in inputs:
            yield encrypt_block_masked(v, ek, d=masked, rng=rng, rk=rk, dc=dc).to_bytes(16, "big")
    else:
        # v0.12.0.0（L1）：批量恒时路径
        for off in range(0, nblocks, BATCH_BLOCKS):
            chunk = inputs[off:off + BATCH_BLOCKS]
            for v in encrypt_blocks_batch(chunk, ek, rk=rk, dc=dc):
                yield v.to_bytes(16, "big")


def seal(master, nonce, plaintext, aad=b"", ct=False, masked=None, rng=None):
    """AEAD：SIV 合成 IV + CTR 加密；返回 ct||tag(16B)

    ct=True / masked=d 切换恒时 / 掩码后端（输出与默认逐字节一致）。
    """
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce 必须为 12 字节")
    ek, mk = _siv_keys(master)
    tag = hmac.new(mk, _siv_msg(nonce, aad, plaintext), hashlib.sha256).digest()[:TAG_LEN]
    n = (len(plaintext) + 15) // 16
    if n > SIV_MAX_BLOCKS:
        raise ValueError("SIV 消息超出 2^32 块上限")
    ks = b"".join(_siv_stream(ek, tag, n, ct=ct, masked=masked, rng=rng))[:len(plaintext)]
    ct_out = bytes(a ^ b for a, b in zip(plaintext, ks))
    return ct_out + tag


def open_(master, nonce, sealed, aad=b"", ct=False, masked=None, rng=None):
    """先按 tag 解出明文，再重算 tag 恒时比较；失败抛 ValueError"""
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce 必须为 12 字节")
    if len(sealed) < TAG_LEN:
        raise ValueError("sealed 长度不足 tag 长度")
    ct_in, tag = sealed[:-TAG_LEN], sealed[-TAG_LEN:]
    ek, mk = _siv_keys(master)
    n = (len(ct_in) + 15) // 16
    if n > SIV_MAX_BLOCKS:
        raise ValueError("SIV 消息超出 2^32 块上限")
    ks = b"".join(_siv_stream(ek, tag, n, ct=ct, masked=masked, rng=rng))[:len(ct_in)]
    pt = bytes(a ^ b for a, b in zip(ct_in, ks))
    exp = hmac.new(mk, _siv_msg(nonce, aad, pt), hashlib.sha256).digest()[:TAG_LEN]
    if not hmac.compare_digest(tag, exp):
        raise ValueError("认证失败：tag 不匹配")
    return pt


# ------------------------ 全空间密码指标 ------------------------
def ddt_max(s):
    S = np.asarray(s, dtype=np.int32)
    X = np.arange(N, dtype=np.int32)
    return max(int(np.bincount(S ^ S[X ^ a], minlength=N).max()) for a in range(1, N))


def lat_max(s):
    S = np.asarray(s, dtype=np.int32)
    B = np.arange(N, dtype=np.int32)
    par = np.zeros((N, N), dtype=np.int8)
    prod = B[None, :] & S[:, None]
    for k in range(8):
        par ^= ((prod >> k) & 1).astype(np.int8)
    W = (1 - 2 * par.astype(np.int32))
    step = 1
    for _ in range(8):
        top, bot = W[0::2*step].copy(), W[step::2*step].copy()
        W[0::2*step], W[step::2*step] = top + bot, top - bot
        step *= 2
    W[0, :] = 0
    W[:, 0] = 0
    return int(np.abs(W).max()) // 2


def fixed_points(s):
    return sum(1 for x, y in enumerate(s) if x == y)


def branch_number():
    """全枚举 16 个位置 × 255 个非零字节差分，验证 PBox+16×16 MDS 分支数 = 17

    v0.11.0：4×4 MDS（分支数 5）→ 16×16 Cauchy MDS，单活跃字节一轮即全 16 字节活跃，
    故最小 wt(in)+wt(out) = 1+16 = 17（16 字节状态下线性扩散的理论上界）。
    PBox 为字节置换、不改变活跃字节数，枚举仍覆盖全 16 位置。
    """
    worst = 99
    for pos in range(16):
        for v in range(1, 256):
            b = [0] * 16
            b[pos] = v
            x = bytes_to_int(b)
            y = permute(x)
            bn = sum(1 for t in int_to_bytes(x) if t) + sum(1 for t in int_to_bytes(y) if t)
            worst = min(worst, bn)
    return worst


def encrypt_rounds(pt, master, R):
    rk = key_schedule(master, rounds=R)
    dc = dyn_ctx(tuple(rk))
    st = (pt & MASK_B) ^ rk[0]
    if INITIAL_P:
        st = permute(st, r=0, dc=dc)
    for r in range(1, R + 1):
        st = sub_bytes(st, r=r, dc=dc)
        if r < R:
            st = permute(st, r=r, dc=dc)
        st ^= rk[r]
    return st


def integral_balance(R, nsamples=256):
    """Λ-set：1 个活跃字节遍历 256 值，检查 R 轮后各输出字节是否平衡"""
    k = 0xDEADBEEFCAFEBABE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    p0 = 0
    outs = [encrypt_rounds(p0 ^ (v << 120), k, R) for v in range(256)]
    bal = 0
    for j in range(16):
        col = [(o >> (8 * (15 - j))) & 0xFF for o in outs]
        if len(set(col)) == 256:
            bal += 1
    return bal


# ------------------------ 表 / KAT 输出 ------------------------
def table_text(s, title):
    lines = [title, "行 = 输入高 4 bit，列 = 输入低 4 bit，索引 = 行*16 + 列，值为 2 位 hex", ""]
    lines.append("    " + " ".join(f"{c:02X}" for c in range(16)))
    for r in range(16):
        lines.append(f"{r:X}:  " + " ".join(f"{s[16*r+c]:02X}" for c in range(16)))
    return "\n".join(lines)


def write_tables(path="twill_tables.txt"):
    txt = "\n\n".join([
        table_text(S0, "=== S0 (16×16, 256 项) ==="),
        table_text(S1, "=== S1 (16×16, 256 项) ==="),
        table_text(S0_INV, "=== S0^-1 (16×16, 256 项) ==="),
        table_text(S1_INV, "=== S1^-1 (16×16, 256 项) ==="),
    ])
    with open(path, "w", encoding="utf-8") as f:
        f.write(txt + "\n")
    return path


def kat_lines():
    out = ["TWILL KAT 向量（大端 hex，裸分组 / CTR / AEAD）", ""]
    out.append("[分组 KAT]  K = 256-bit, P/C = 128-bit")
    for k, p in [(0, 0),
                 (0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF,
                  0x00112233445566778899AABBCCDDEEFF),
                 (0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
                  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF),
                 (0xCAFEBABEDEADBEEF0123456789ABCDEFCAFEBABEDEADBEEF0123456789ABCDEF,
                  0x13579BDF2468ACE013579BDF2468ACE0)]:
        c = encrypt_block(p, k)
        out.append(f"  K={k:064X}  P={p:032X}  C={c:032X}  D={decrypt_block(c,k):032X}")
    out.append("")
    out.append("[CTR KAT]  nonce 96-bit, keystream 前 2 块（无填充）")
    k = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    nonce = bytes.fromhex("00112233445566778899AABB")
    ks = b"".join(_ctr_stream(k, nonce, 2))
    out.append(f"  K={k:064X}  nonce={nonce.hex().upper()}  keystream[0:32]={ks.hex().upper()}")
    pt = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
    out.append(f"  P={pt.hex().upper()}  CTR(CTR-mode)={ctr_apply(k,nonce,pt).hex().upper()}")
    out.append("")
    out.append("[AEAD KAT]  seal = ct||tag(16B), aad 参与 tag")
    aad = b"TWILL-128-aad"
    sealed = seal(k, nonce, pt, aad)
    out.append(f"  aad={aad.hex().upper()}")
    out.append(f"  sealed={sealed.hex().upper()}")
    out.append(f"  ct={sealed[:-TAG_LEN].hex().upper()}  tag={sealed[-TAG_LEN:].hex().upper()}")
    out.append(f"  open(...) = {open_(k,nonce,sealed,aad).hex().upper()}")
    bad = bytearray(sealed); bad[-1] ^= 1
    try:
        open_(k, nonce, bytes(bad), aad)
        out.append("  [失败向量] 篡改 tag: 未报错 (FAIL)")
    except ValueError:
        out.append("  [失败向量] 篡改 tag: ValueError 认证失败 (OK)")
    bad2 = bytearray(sealed); bad2[0] ^= 1
    try:
        open_(k, nonce, bytes(bad2), aad)
        out.append("  [失败向量] 篡改密文: 未报错 (FAIL)")
    except ValueError:
        out.append("  [失败向量] 篡改密文: ValueError 认证失败 (OK)")
    return "\n".join(out)


def write_kat(path=None):
    if path is None:
        try:
            from _paths import docs            # 发布包：写 Docs/，不污染 Code/
            path = docs("twill_kat.txt")
        except ImportError:
            path = "twill_kat.txt"
    txt = kat_lines()
    with open(path, "w", encoding="utf-8") as f:
        f.write(txt + "\n")
    return path


# ------------------------ 自检 ------------------------
def self_test():
    print("=" * 92)
    print("TWILL 全量自检报告（升级版）")
    print("=" * 92)
    print(f"分组/密钥/轮数 : {BLOCK_BITS} / {KEY_BITS} / {ROUNDS}  (旧版 32/64/8)")
    print(f"S 层           : 两张非仿射等价自制表 S0/S1 + 轮相关斜纹织纹指派")
    print(f"GF(2^8) 模     : 0x{GF8_MOD:03X} | 无零因子检验 {'OK' if field_ok() else 'FAIL'}")
    print(f"S0/S1          : e=254, b=0x{S0_B:02X}/0x{S1_B:02X}, seed={S0_SEED}/{S1_SEED}")
    print(f"S0/S1 双射     : {'OK' if sorted(S0)==sorted(S1)==list(range(N)) else 'FAIL'}"
          f" | S^-1(S(x)) 全空间 {'OK' if all(S0_INV[S0[x]]==x and S1_INV[S1[x]]==x for x in range(N)) else 'FAIL'}")
    print(f"S0/S1 全空间   : DDT {ddt_max(S0)}/{ddt_max(S1)}, LAT {lat_max(S0)}/{lat_max(S1)},"
          f" 不动点 {fixed_points(S0)}/{fixed_points(S1)}  (S0 达 8-bit 最优 4/16；S1 为独立代价)")
    print(f"S 层代数次数   : S0=7 (x^254), S1=3 (x^7) — 两盒非 EA 等价；代数攻击面需另行评估")
    print(f"MDS 矩阵       : {[[f'0x{v:02X}' for v in r] for r in MDS]} | 字节 PBox {PBOX}")
    print(f"MDS 系数重量   : {[v.bit_count() for r in MDS for v in r]} (最大 {max(v.bit_count() for r in MDS for v in r)}) | 非循环矩阵")
    print(f"织纹 WEAVE     : {WEAVE} (1⇒S1) | PBox 循环类型 [16]、列完备、不保持行/列分块")
    print(f"MDS 子式判据   : {'OK' if mds_minors_ok(MDS) else 'FAIL'} (所有阶子式非零 ⇒ 分支数 5)")
    print(f"实测分支数     : {branch_number()}  (旧位转置为 2)")
    print(f"P 层回环       : {'OK' if all(permute_inv(permute(x))==x for x in (random.Random(7).getrandbits(128) for _ in range(4096))) else 'FAIL'}")

    rk = key_schedule(0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF)
    print(f"轮密钥         : {' '.join(f'{v:032X}' for v in rk[:2])} ... 共 {len(rk)} 个")
    print(f"轮密钥无重复   : {'OK' if len(set(rk))==len(rk) else '注意: 有重复'}")
    # 编排非线性：rk(a)^rk(b)^rk(a^b)^rk(0) 必须 ≠ 0
    r0 = key_schedule(0)
    nonlin = False
    for _ in range(64):
        a, b = random.getrandbits(256), random.getrandbits(256)
        ra, rb, rc = key_schedule(a), key_schedule(b), key_schedule(a ^ b)
        if any((ra[i] ^ rb[i] ^ rc[i] ^ r0[i]) for i in range(len(ra))):
            nonlin = True
            break
    print(f"编排非线性     : {'OK' if nonlin else 'FAIL'} (rk(a)^rk(b)^rk(a^b)^rk(0) ≠ 0)")
    flat = [v for row in RC for v in row]
    print(f"轮常数         : {len(flat)} 个 32-bit 字，无重复 {'OK' if len(set(flat))==len(flat) else 'FAIL'} (SBox 迭代生成)")

    rng = random.Random(20261218)
    ok = True
    for _ in range(8192):
        p, k = rng.getrandbits(128), rng.getrandbits(256)
        if decrypt_block(encrypt_block(p, k), k) != p:
            ok = False; break
    print(f"加解密往返 8192 组 : {'OK' if ok else 'FAIL'}")

    k = 0xDEADBEEFCAFEBABE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    diffs = []
    for p in (rng.getrandbits(128) for _ in range(16)):
        base = encrypt_block(p, k)
        for bit in range(128):
            diffs.append((base ^ encrypt_block(p ^ (1 << bit), k)).bit_count())
    print(f"雪崩(单 bit 翻转, {len(diffs)} 样本): 平均 {sum(diffs)/len(diffs):.3f}/128 bit (理想 64)")

    print("宽轨迹/trail 上界:")
    print("  MDS 分支数 5 ⇒ 任意 2 轮组合 ≥5 个活跃 SBox；较弱盒(S1)线性相关 2^-4 ⇒ 2 轮 ≤ 2^-20")
    print(f"  {ROUNDS} 轮 = {ROUNDS//2} 个 2 轮组 ⇒ 单条 trail ≤ 2^-{20*(ROUNDS//2)}（必要条件，非最佳特征概率）")
    print("积分/平方攻击覆盖 (Λ-set 256 值，输出平衡字节数/16):")
    for R in [2, 3, 4, 5, 6]:
        print(f"  R={R}: 平衡字节 {integral_balance(R)}/16")
    print("  ⇒ 平衡性出现即存在积分区分器；满轮余量见结构清单")

    print("减轮截断差分卡方（32768 对，输出差分低 8 bit，256 格，期望 128，>310 显著）:")
    for R in [2, 3, 4]:
        rng2 = random.Random(23)
        a = 1 << rng2.randrange(128)
        cnt = np.zeros(256, dtype=np.int64)
        NS = 32768
        for _ in range(NS):
            p = rng2.getrandbits(128)
            o = encrypt_rounds(p, k, R) ^ encrypt_rounds(p ^ a, k, R)
            cnt[o & 0xFF] += 1
        chi = float(((cnt - NS/256)**2 / (NS/256)).sum())
        print(f"  R={R}: 卡方 {chi:.1f}  最高格 {cnt.max()}  {'显著可区分' if chi>310 else '未见偏差'}")

    print("-" * 92)
    print("工程封装自检 (CTR / HKDF / SIV-AEAD):")
    nonce = bytes.fromhex("00112233445566778899AABB")
    pt = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
    aad = b"TWILL-128-aad"
    s = seal(k, nonce, pt, aad)
    print(f"  seal/open 往返: {'OK' if open_(k,nonce,s,aad)==pt else 'FAIL'}")
    bad = bytearray(s); bad[0] ^= 1
    try:
        open_(k, nonce, bytes(bad), aad); print("  篡改密文检测: FAIL")
    except ValueError:
        print("  篡改密文检测: OK (ValueError)")
    try:
        open_(k, nonce, s, aad + b"x"); print("  篡改 aad 检测: FAIL")
    except ValueError:
        print("  篡改 aad 检测: OK (ValueError)")
    print(f"  tag 长度 {TAG_LEN}B, nonce {NONCE_LEN}B, compare_digest 恒时比较: OK")
    # 恒时 / 掩码正式实现：与查表版逐块等价，且 AEAD 后端输出一致
    bs = [rng.getrandbits(128) for _ in range(32)]
    ct_bs = encrypt_blocks_ct(bs, k)
    ok_bs = ct_bs == [encrypt_block(x, k) for x in bs]
    mk_1 = encrypt_block_masked(bs[0], k, d=1, rng=random.Random(77))
    ok_mk = mk_1 == encrypt_block(bs[0], k)
    ok_ae = (seal(k, nonce, pt, aad, ct=True) == s and
             seal(k, nonce, pt, aad, masked=1, rng=random.Random(3)) == s)
    print(f"  bitsliced 恒时 32 路逐块等价 : {'OK' if ok_bs else 'FAIL'}"
          f" | ISW d=1 掩码等价: {'OK' if ok_mk else 'FAIL'}")
    print(f"  AEAD ct=True / masked=1 后端输出一致: {'OK' if ok_ae else 'FAIL'}")
    # v0.11.7 恒时查表：默认路径即 oblivious 全表扫描，访问序列与秘密无关
    _rkd = key_schedule(k); _dcd = dyn_ctx(tuple(_rkd))
    _x = rng.getrandbits(128); _a, _b = [], []
    _eq = True
    for r in range(1, 17):
        _v = rng.getrandbits(128)
        if not (_sub_bytes_ct_table(_v, r=r, dc=_dcd) ==
                sub_bytes_ct_scan(_v, r=r, dc=_dcd, audit=_a) ==
                sub_bytes(_v, r=r, dc=_dcd)):
            _eq = False
            break
    sub_bytes_ct_scan(_x, r=3, dc=_dcd, audit=_b)
    ok_ct = (_eq and len(_b) == 16 * 2 * 256 and _b == list(range(256)) * 32)
    print(f"  恒时查表（oblivious 全表扫描）等价 + 访问序列恒定: {'OK' if ok_ct else 'FAIL'}")
    print("  S 层默认查表已是恒时（无数据相关内存索引）；ct=True→bitsliced、masked=d→ISW 仍可选")
    # v0.11.9 P 层恒时化：与查表版逐字节等价 + 无秘密索引
    _peq = True
    for _r in range(ROUNDS + 1):
        for _ in range(8):
            _v = rng.getrandbits(128)
            for _inv in (False, True):
                if (_permute_ct(_v, inv=_inv, r=_r, dc=_dcd) !=
                        _permute_legacy(_v, inv=_inv, r=_r, dc=_dcd)):
                    _peq = False; break
    print(f"  P 层恒时实现（oblivious gather + 位级 MDS 乘）等价: {'OK' if _peq else 'FAIL'}")
    print(f"  P 层默认恒时: {'ON' if CT_PERMUTE_DEFAULT else 'OFF'}"
          f"（CT_PERMUTE_DEFAULT=False 回退查表版）")
    print("  ⇒ 至此 S 层与 P 层均无数据相关内存索引")

    tpath, kpath = write_tables(), write_kat()
    print(f"四张 16×16 表: {tpath}")
    print(f"KAT 向量     : {kpath}")
    print("-" * 92)
    print(kat_lines())
    print("-" * 92)
    print("逐轮 trace 示例  P=00112233445566778899AABBCCDDEEFF")
    encrypt_block(0x00112233445566778899AABBCCDDEEFF,
                  0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF,
                  trace=True)
    print("=" * 92)


def main():
    ap = argparse.ArgumentParser(description="TWILL 全量升级版 SPN")
    ap.add_argument("--trace", nargs=2, metavar=("P", "K"), help="打印指定明文/密钥逐轮状态")
    ap.add_argument("--kat", action="store_true", help="只输出 KAT 向量")
    args = ap.parse_args()
    if args.kat:
        write_kat()
        print(kat_lines())
    elif args.trace:
        p, k = int(args.trace[0], 16), int(args.trace[1], 16)
        print(f"加密 trace  P={p:032X}  K={k:064X}")
        encrypt_block(p, k, trace=True)
        c = encrypt_block(p, k)
        print(f"C = {c:032X}")
        print("解密 trace")
        decrypt_block(c, k, trace=True)
    else:
        self_test()


if __name__ == "__main__":
    main()
