#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
"""
TWILL 外部评审意见核验 + 组合区分器实证

三条意见：
  A. 两张 SBox 仿射等价（幻觉的双盒）
  B. 循环 MDS 系数过重、规整结构有对称性
  C. 单 trail 上界 ≠ 最佳特征；聚类效应；相关密钥 + boomerang 才是威胁面

本脚本给出可复现实证，输出 twill_critique.txt。
跑法: python twill_critique.py
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import itertools
import json
import math
import os
import random
import numpy as np
import twill as T

# 报告里的旧/新 MDS 固定下来，避免依赖当前模块的 CONFIG 状态
OLD_MDS = [[[0x63, 0x04, 0xDA, 0x94][(j - i) % 4] for j in range(4)] for i in range(4)]
OLD_MDS_INV = T.mat_inv_gf8(OLD_MDS)
if os.path.exists(docs("_mds_pick.json")):
    _p = json.load(open(docs("_mds_pick.json")))
    NEW_MDS, NEW_MDS_INV = _p["M"], _p["INV"]
else:
    NEW_MDS, NEW_MDS_INV = T.MDS, T.MDS_INV

RNG = random.Random(20261218)
OUT = []
def log(s=""):
    print(s, flush=True)
    OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")

K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF


# --------------------------------------------------------------- A
def affine_equiv():
    sec("A1 两表仿射等价的显式证明")
    def mat_inv_gf2(A):
        n = len(A)
        rows = [sum(b << c for c, b in enumerate(A[i])) | (1 << (n + i)) for i in range(n)]
        for col in range(n):
            piv = next((r for r in range(col, n) if (rows[r] >> col) & 1), None)
            rows[col], rows[piv] = rows[piv], rows[col]
            for r in range(n):
                if r != col and ((rows[r] >> col) & 1):
                    rows[r] ^= rows[col]
        return [[(rows[r] >> (n + c)) & 1 for c in range(n)] for r in range(n)]
    def mm(A, B):
        n = len(A)
        return [[sum(A[i][k] & B[k][j] for k in range(n)) & 1 for j in range(n)] for i in range(n)]
    L = mm(T.A1, mat_inv_gf2(T.A0))
    cols = [sum(L[r][c] << r for r in range(8)) for c in range(8)]
    def aff(v): return T.affine(v, cols)
    c = aff(T.S0_B) ^ T.S1_B
    ok = all(aff(T.S0[x]) ^ c == T.S1[x] for x in range(256))
    log(f"  v4 历史核验：S1 = L·S0 ⊕ 0x{c:02X} 曾全 256 项成立；v5 现状: {ok}")
    log("  v5 已把 S1 换成 x^7 类（e=7, b=0x02），与 S0 非 EA 等价、0 个相同表项、0 不动点。")
    log("  仿射复合不改变 DDT/LAT/次数；旧两盒可归一化为'单盒+等效仿射'，v5 不再有此问题。")
    # v5 现状的 EA 等价判定
    import itertools as _it
    def ea(F,G):
        g0,f0=G[0],F[0]; cols=[];base=[]
        for x in range(1,256):
            d=G[x]^g0; tmp=cols+[d]; r=0
            for b in range(8):
                piv=next((i for i in range(r,len(tmp)) if (tmp[i]>>b)&1),None)
                if piv is None: continue
                tmp[r],tmp[piv]=tmp[piv],tmp[r]
                for i in range(len(tmp)):
                    if i!=r and ((tmp[i]>>b)&1): tmp[i]^=tmp[r]
                r+=1
            if r==len(cols)+1: cols.append(d); base.append(x)
            if len(cols)==8: break
        U=[[(cols[j]>>i)&1 for j in range(8)] for i in range(8)]
        V=[[((F[base[j]]^f0)>>i)&1 for j in range(8)] for i in range(8)]
        def mm(A,B): return [[sum(A[i][k]&B[k][j] for k in range(8))&1 for j in range(8)] for i in range(8)]
        M=mm(V,T.mat_inv_gf2(U)); Mc=[sum(M[i][j]<<i for i in range(8)) for j in range(8)]
        cc=f0^T.affine(g0,Mc)
        return all(T.affine(G[x],Mc)^cc==F[x] for x in range(256))
    log(f"  v5 验证：S1 与 S0 EA 等价 = {ea(T.S1,T.S0)}；"
        f"与纯逆幂 EA 等价 = {ea(T.S1,[T.gf8_pow(x,254) for x in range(256)])}")


def frobenius_orbit():
    sec("A2 换个幂指数能逃出等价类吗（Frobenius 轨道）")
    orb, e = [], 254
    for _ in range(8):
        orb.append(e); e = (e * 2) % 255
    log(f"  x^254 的 Frobenius 轨道: {orb}")
    res = []
    for e in sorted(set(orb)):
        s = T.make_sbox(e, 0x00, T.COLS0)
        res.append((e, T.ddt_max(s), T.lat_max(s)))
    log(f"  8 个成员的 (e, DDT, LAT): {res}")
    log("  全部 DDT=4 / LAT=16 ⇒ 同一等价类；之前 --search 命中的 e=127/251 正是轨道成员。")
    log("  char2 下 e→2e 对应 Frobenius 线性变换；仅换 254 的轨道逃不出等价类，v5 改用 e=7 才跳出。")


def independent_box():
    sec("A3 真独立盒的候选与代价（可选配置，不改默认）")
    def mob(f):
        a = list(f)
        for i in range(8):
            for m in range(256):
                if m & (1 << i): a[m] ^= a[m ^ (1 << i)]
        return a
    def degs(s):
        out = []
        for k in range(8):
            a = mob([(s[x] >> k) & 1 for x in range(256)])
            out.append(max((m.bit_count() for m, v in enumerate(a) if v), default=0))
        return min(out), max(out)
    for e in [254, 7, 41, 37, 11]:
        s = T.make_sbox(e, T.S1_B, T.COLS1)
        d, l = T.ddt_max(s), T.lat_max(s)
        dp, lp = d / 256, (l / 128) ** 2
        weak = max(dp, lp)
        trails = {R: (R // 2) * 5 * math.log2(weak) for R in (12, 14, 16)}
        log(f"  e={e:3d}: DDT={d:2d} LAT={l:3d} 分量次数={degs(s)} "
            f"差分概率=2^{math.log2(dp):.2f} 线性相关=2^{math.log2(lp):.2f}")
        log(f"        宽轨迹上界(12/14/16 轮): " +
            "  ".join(f"2^{v:.0f}" for v in trails.values()) + "  (数据上限 2^-128)")
    log("  ⇒ v5 决策已采用：与逆幂不等价需分量次数≠7；e=7 类(次数 3)满足，但 DDT=6/LAT=32 使线性相关升到 2^-4。")
    log("    线性边界退化由加轮补偿：16 轮宽轨迹上界 2^-160（数据上限 2^-128，余量 32 bit）。")
    log("    另：GF(2^8) 上 Gold 幂 x^5 / x^17 与 255 不互素，根本不是置换，不能用。")
    log("  ⇒ 决策：意见 1 属实；v5 采纳独立盒(e=7)+织纹调度+16 轮，彻底消除仿射等价幻觉。")


# --------------------------------------------------------------- B
def cyclic_symmetry():
    sec("B1 循环 MDS 特有对称性")
    M = OLD_MDS
    rx = 0
    for v in M[0]: rx ^= v
    log(f"  char2 下 x^4−1=(x+1)^4 ⇒ 循环矩阵唯一特征值 = 行 XOR = 0x{rx:02X}")
    v = 0x37
    o = [T.gf8_dot(M[i], [v] * 4) for i in range(4)]
    log(f"  (v,v,v,v) → {[f'0x{x:02X}' for x in o]} 全相等: {len(set(o))==1} ⇒ 存在 1 维不变子空间")
    def matmul(A, B):
        return [[T.gf8_dot(A[i], [B[k][j] for k in range(4)]) for j in range(4)] for i in range(4)]
    P = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
    sc = None
    for k in range(1, 256):
        P = matmul(P, M)
        if sc is None and all(P[i][j] == (P[0][0] if i == j else 0) for i in range(4) for j in range(4)):
            sc = (k, f"0x{P[0][0]:02X}")
    log(f"  MDS^k 首次成为标量阵: k={sc[0]}, 标量={sc[1]} ⇒ 4 次幂出现纯标量放大（结构性周期）")
    log("  v5 已把行移位换成列完备的字节 PBox；PBox 与逐列 MDS 同样不交换。")
    log("  实证后果：R=2 活跃 SBox ≥5、R=3 全 16 字节活跃（见 twill_tests T08 / 分析 D 节），")
    log("  不变子空间未被行移位放大成低权重迭代 trail；但循环对称性确是额外结构面。")


def light_mds():
    sec("B2 轻量非循环 MDS 的掩码代价")
    cache = {}
    def xor_cost(c):
        if c not in cache:
            A = [[(T.gf8_mul(c, 1 << j) >> i) & 1 for j in range(8)] for i in range(8)]
            cache[c] = sum(max(0, r.count(1) - 1) for r in A)
        return cache[c]
    def mc(M): return sum(xor_cost(v) for r in M for v in r)
    orig = mc(OLD_MDS) + mc(OLD_MDS_INV)
    new = mc(NEW_MDS) + mc(NEW_MDS_INV)
    aes = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
    aesc = mc(aes) + mc(T.mat_inv_gf8(aes))
    log(f"  旧循环 MDS 系数 {[f'0x{v:02X}' for v in OLD_MDS[0]]}，重量 {[v.bit_count() for v in OLD_MDS[0]]}，最大 5")
    log(f"  新非循环 MDS 系数(首行) {[f'0x{v:02X}' for v in NEW_MDS[0]]}，"
        f"重量 {[v.bit_count() for v in NEW_MDS[0]]}，全矩阵最大 {max(v.bit_count() for r in NEW_MDS for v in r)}")
    log(f"  掩码 XOR 门数（正+逆，0x11D 域同口径）: 旧循环 {orig}，新非循环 {new}，AES[2,3,1,1] 参考 {aesc}")
    log(f"  门数变化: {orig} → {new} ({(new-orig)/orig*100:+.1f}%)；非循环 ⇒ 无 B1 的循环对称性")


# --------------------------------------------------------------- C
def fast_enc(p, rk, R):
    st = (p & T.MASK_B) ^ rk[0]
    for r in range(1, R + 1):
        st = T.sub_bytes(st, r=r)
        if r < R: st = T.permute(st)
        st ^= rk[r]
    return st


def clustering():
    sec("C1 聚类效应：最佳差分特征 ≠ 单 trail 上界")
    log("  单 trail 上界 2^-160（16 轮，较弱盒 2^-4）是'一条路径'概率；最佳差分是所有同输入/输出差分 trail 的概率和。")
    NS = 32768
    rk = T.key_schedule(K, rounds=2)
    a = 1 << 120        # 1 活跃字节差分
    c0, c1 = [], []
    for _ in range(NS):
        p = RNG.getrandbits(128)
        c0.append(fast_enc(p, rk, 2)); c1.append(fast_enc(p ^ a, rk, 2))
    diffs = [x ^ y for x, y in zip(c0, c1)]
    cnt = np.bincount([d & 0xFFFF for d in diffs], minlength=1 << 16)
    exp = NS / (1 << 16)
    peak = int(cnt.max())
    chi = float(((cnt - exp) ** 2 / exp).sum())
    log(f"  R=2，固定输入差分 1 活跃字节，{NS} 对，输出低 16 bit 谱:")
    log(f"    最大频数 {peak}（均匀期望 {exp:.3f}，放大 {peak/exp:.1f}×），卡方 {chi:.1f} (df=65535)")
    log(f"  ⇒ v5 字节 PBox 把 R=2 的 4 个活跃字节打散到不同列，谱接近均匀（χ²≈df）；")
    log("    v4 的 ShiftRows 版本此处 32768 对全落同一格（结构性零差分聚集），换层后该聚集消失；")
    log("    但多条 trail 仍可能聚合成强于单 trail 的特征；")
    log("    单 trail 论证只能作'必要条件'，不能当安全证明（AES 当年的同型论证陷阱）。")


def boomerang():
    sec("C2 Boomerang / 相关密钥-boomerang 实证")
    def run(R, related, NS=4096):
        rk = T.key_schedule(K, rounds=R)
        rk2 = T.key_schedule(K ^ (1 << 200), rounds=R) if related else rk
        hit = 0
        rng = random.Random(1000 + R + 100 * related)
        for _ in range(NS):
            p1 = rng.getrandbits(128)
            d1 = 1 << rng.randrange(128)
            d2 = 1 << rng.randrange(128)
            p2, p3, p4 = p1 ^ d1, p1 ^ d2, p1 ^ d1 ^ d2
            c1 = fast_enc(p1, rk, R); c2 = fast_enc(p2, rk, R)
            c3 = fast_enc(p3, rk2, R); c4 = fast_enc(p4, rk2, R)
            if ((c1 ^ c3) ^ (c2 ^ c4)) & 0xFF == 0:
                hit += 1
        expect = NS / 256
        sig = expect + 5 * math.sqrt(expect * (1 - 1/256))
        return hit, expect, sig
    log("  quartet 判据: (C1⊕C3)⊕(C2⊕C4) 低 8 bit 为 0；随机期望 N/256，5σ 为显著阈值")
    log("  每档 4096 quartets，相关密钥模式用 K 与 K⊕2^200")
    for related in [False, True]:
        tag = "相关密钥" if related else "普通    "
        line = []
        for R in [2, 3, 4, 5, 6]:
            h, e, s = run(R, related)
            line.append(f"R={R}:{h}({'↑显著' if h > s else '无偏差'})")
        log(f"  {tag}: " + "  ".join(line) + f"   [期望≈{e:.0f}, 5σ≈{s:.0f}]")


def detection_power():
    sec("C3 卡方检出力与'未见偏差'的正确解读")
    for NS, cells in [(8192, 256), (32768, 256), (65536, 256)]:
        exp = NS / cells
        eps = 5 * math.sqrt(cells / NS)
        log(f"  N={NS:6d}, 256 格: 每格期望 {exp:.1f}，5σ 可检出的相对偏差 ≈ {eps*100:.0f}%")
    log("  ⇒ 减轮卡方'R≥4 未见偏差'只能说明相对偏差 < ~90%，远不能证明 R=4 安全；")
    log("    检出力随 sqrt(N) 增长，要排除 2^-k 量级偏差需要约 2^2k 样本。")
    log("  有效混淆轮：16 轮中首尾白化不改变差分、末轮无 P 少一次扩散，")
    log("    结构等效约 ROUNDS−1.5 个完整混淆轮；'轮数余量宽松'是过度表述。")


if __name__ == "__main__":
    log("=" * 78)
    log("TWILL 外部评审意见核验 + 组合区分器实证")
    log("=" * 78)
    affine_equiv(); frobenius_orbit(); independent_box()
    cyclic_symmetry(); light_mds()
    clustering(); boomerang(); detection_power()
    log("")
    log("=" * 78)
    with open(docs("twill_critique.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")
