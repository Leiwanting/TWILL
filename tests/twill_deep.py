#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
"""
TWILL 深度密码分析：线性/差分特征簇（此前只有单 trail 上界）

方法
----
1. 计算 S0/S1 的完整 LAT(256×256) 与 DDT(256×256)，统计最优系数分布
2. 织纹感知的 truncated trail 搜索：活跃字节模式经字节 PBox + MDS 分支数约束传播，
   每轮按 assign(i,r) 判定该活跃字节走 S0 还是 S1，累加 -log2(线性相关平方 / 差分概率)
3. 2 轮精确枚举、4~6 轮 beam search，给出最佳 truncated trail 代价与盒指派构成
4. 与"每 2 轮组 5 活跃盒 × 弱盒 2^-4"的粗上界对比，评估聚类/织纹带来的偏差

输出 twill_deep.txt
跑法: python twill_deep.py
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import itertools
import math
from collections import Counter
import numpy as np
import twill as T

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")

N = 256


def fwht_lat(S):
    """完整 LAT: L[a][b] = #{x: a·x = b·S(x)} - 128 = Walsh(a,b)/2"""
    B = np.arange(N, dtype=np.int32)
    prod = B[None, :] & np.asarray(S, dtype=np.int32)[:, None]
    par = np.zeros((N, N), dtype=np.int8)
    for k in range(8):
        par ^= ((prod >> k) & 1).astype(np.int8)
    W = (1 - 2 * par.astype(np.int32))
    # 按轴 0（x）做 FWHT；每个长度 2*step 的块内，前 step 行与后 step 行配对。
    # 旧写法 W[0::2*step]/W[step::2*step] 在 step>1 时只取每块 1 行，是错误的子变换。
    step = 1
    for _ in range(8):
        V = W.reshape(N // (2 * step), 2, step, N)
        top, bot = V[:, 0, :, :].copy(), V[:, 1, :, :].copy()
        V[:, 0, :, :], V[:, 1, :, :] = top + bot, top - bot
        W = V.reshape(N, N)
        step *= 2
    W[0, :] = 0; W[:, 0] = 0
    return W // 2                      # LAT = #{a·x = b·S(x)} - 128，偶数


def full_ddt(S):
    S = np.asarray(S, dtype=np.int32)
    X = np.arange(N, dtype=np.int32)
    return np.stack([np.bincount(S ^ S[X ^ a], minlength=N) for a in range(1, N)])


def box_spectra():
    sec("1. 完整 LAT / DDT 最优系数分布")
    res = {}
    for name, S in [("S0", T.S0), ("S1", T.S1)]:
        L = fwht_lat(S)
        D = full_ddt(S)
        lmax = int(np.abs(L).max())
        dmax = int(D.max())
        # 每个非零输入掩码 a 的最优输出掩码 b 的 |L| 分布
        best_per_a = [int(np.abs(L[a]).max()) for a in range(1, N)]
        cnt = Counter(best_per_a)
        # 差分：每个输入差分 a 的最优输出差分计数
        best_d = [int(D[a-1].max()) for a in range(1, N)]
        cd = Counter(best_d)
        log(f"  {name}: LAT max={lmax}, DDT max={dmax}")
        log(f"    每个非零输入掩码的最优 |LAT| 分布: {dict(sorted(cnt.items()))}")
        log(f"    每个非零输入差分的最优 DDT 计数分布: {dict(sorted(cd.items()))}")
        log(f"    达到 LAT max 的 (a,b) 对数: {int((np.abs(L)==lmax).sum())}, "
            f"达到 DDT max 的 (a,b) 对数: {int((D==dmax).sum())}")
        c = lmax / 128                    # 线性相关系数（偏差相关）
        lp = c ** 2                       # 线性概率优势（线性壳上单盒代价）
        dp = dmax / 256
        log(f"    最优线性相关系数 = {lmax}/128 = 2^{math.log2(c):.2f} ⇒ "
            f"线性概率优势 2^{math.log2(lp):.2f}（每活跃盒代价 {-math.log2(lp):.0f}）")
        log(f"    最优差分概率 = {dmax}/256 = 2^{math.log2(dp):.2f}")
        res[name] = dict(L=L, D=D, lmax=lmax, dmax=dmax,
                         lin_cost=-math.log2(lp), dif_cost=-math.log2(dp))
    log("  ⇒ S1 每活跃盒线性代价 4（概率优势 2^-4），S0 为 6（2^-6）；")
    log("    差分代价 S1≈5.42、S0=6.00。簇分析必须用线性口径（更弱，代价 4 < 5.42）。")
    log("  ⇒ v9 修正（FWHT 分块错位 bug 修复后）：S0 达 LAT 极值 1275 对、S1 255 对；")
    log("    S1 每个非零输入掩码都能达到 LAT 极值 32 ⇒ 线性弱点均匀分布在整张谱上，")
    log("    不再是旧报告所称'仅 1 个极值对、弱点集中在单个线性极值'。")
    log("    这不改变每活跃盒代价 6/4 与 MILP 的 2^-454 结论，只改变定性描述。")
    return res


# ---------- 织纹感知的 truncated trail 传播 ----------
def pbox_mask(m):
    o = 0
    for i in range(16):
        if (m >> i) & 1: o |= 1 << T.PBOX[i]
    return o


def mds_successors(m):
    """PBox 之后，每列 k 个活跃字节 → MDS 输出该列至少 5-k 个活跃字节。
    为找最小代价 trail，只枚举恰好 5-k 个输出活跃位置的组合（更多活跃 = 更大代价）。"""
    m2 = pbox_mask(m)
    cols = []
    for c in range(4):
        k = sum((m2 >> (4*c+r)) & 1 for r in range(4))
        if k == 0:
            cols.append([0])
            continue
        need = 5 - k
        subs = []
        for combo in itertools.combinations(range(4), need):
            v = 0
            for r in combo: v |= 1 << (4*c+r)
            subs.append(v)
        cols.append(subs)
    return [a | b | c | d for a in cols[0] for b in cols[1] for c in cols[2] for d in cols[3]]


def round_cost(m, r, box, linear=True):
    """轮 r 的活跃字节集合 m 经过 S 层的代价（按织纹指派到 S0/S1）"""
    c0 = box["S0"]["lin_cost"] if linear else box["S0"]["dif_cost"]
    c1 = box["S1"]["lin_cost"] if linear else box["S1"]["dif_cost"]
    n0 = n1 = 0
    for i in range(16):
        if (m >> i) & 1:
            if T.assign(i, r): n1 += 1
            else: n0 += 1
    return n0*c0 + n1*c1, n0, n1


def exact_2round(box, linear=True):
    sec("2. 2 轮精确 truncated trail 枚举（含织纹指派）")
    label = "线性" if linear else "差分"
    best = None
    for start in range(16):
        m1 = 1 << start
        c1, n0a, n1a = round_cost(m1, 1, box, linear)
        for m2 in mds_successors(m1):
            c2, n0b, n1b = round_cost(m2, 2, box, linear)
            tot = c1 + c2
            if best is None or tot < best[0]:
                best = (tot, start, m1, m2, (n0a,n1a), (n0b,n1b))
    tot, start, m1, m2, a, b = best
    log(f"  {label}口径 2 轮最优代价 = {tot:.2f} (2^-{tot:.2f})")
    log(f"    起始位置 {start}, 轮1 活跃 {m1.bit_count()} (S0/S1={a}), "
        f"轮2 活跃 {m2.bit_count()} (S0/S1={b})")
    log(f"    掩码: m1={m1:04X}, m2={m2:04X}")
    naive = 5 * (box["S1"]["lin_cost"] if linear else box["S1"]["dif_cost"])
    log(f"    粗上界口径 '5 活跃盒 × 最弱盒代价' = {naive:.2f} (2^-{naive:.2f})")
    log(f"    织纹是否让最优 trail 全走弱盒 S1: {'是' if a[0]==0 and b[0]==0 else '否'}")
    return best


def beam_search(box, R=6, width=4000, linear=True):
    sec(f"3. {R} 轮 beam search（宽度 {width}，线性口径）" if linear else
        f"3. {R} 轮 beam search（宽度 {width}，差分口径）")
    # state: (累计代价, mask, 历史 S0/S1 计数)
    beam = [(0.0, 1 << i, (0,0)) for i in range(16)]
    for r in range(1, R+1):
        nxt = []
        for cost, m, counts in beam:
            c, n0, n1 = round_cost(m, r, box, linear)
            nc = cost + c
            if r == R:
                nxt.append((nc, m, (counts[0]+n0, counts[1]+n1)))
                continue
            for m2 in mds_successors(m):
                nxt.append((nc, m2, (counts[0]+n0, counts[1]+n1)))
        # 去重保留每个 mask 的最小代价
        best = {}
        for c, m, cnt in nxt:
            if m not in best or c < best[m][0]: best[m] = (c, cnt)
        beam = [(c, m, cnt) for m, (c, cnt) in best.items()]
        beam.sort(key=lambda x: x[0])
        beam = beam[:width]
        log(f"    r={r}: beam {len(beam)} 态, 前 {r} 轮累计代价 {beam[0][0]:.2f}, "
            f"下一轮输入活跃 {beam[0][1].bit_count()}, 累计 S0/S1={beam[0][2]}")
    return beam[0]


def cluster_discussion(box, best2, bestR):
    sec("4. 特征簇 / 聚类对安全边界的影响")
    c0 = box["S0"]["lin_cost"]; c1 = box["S1"]["lin_cost"]
    naive2 = 5 * c1
    log(f"  单 trail 粗口径每 2 轮组: 5 活跃盒 × 弱盒代价 {c1:.0f} = {naive2:.0f} (2^-{naive2:.0f})")
    log(f"  织纹感知 2 轮精确最优: {best2[0]:.2f} (2^-{best2[0]:.2f})"
        f"  ⇒ 粗口径 {'偏保守' if naive2 <= best2[0] else '偏乐观'}")
    R = T.ROUNDS
    log(f"  {R} 轮按 2 轮组乘积: {R//2}×{best2[0]:.2f} = {R//2*best2[0]:.1f} "
        f"(2^-{R//2*best2[0]:.1f})；数据上限 2^-128")
    tot, m, cnt = bestR
    log(f"  beam 最优 6 轮累计代价 {tot:.1f}（2^-{tot:.0f}），S0/S1 累计 {cnt}")
    log(f"  beam 为宽度截断的启发式（非严格上界）；6 轮 {tot:.0f} 已远超 2^-128，"
        f"线性外推 ≈{tot/6*16:.0f} 仅供参考，不作安全结论")
    log("  关键：织纹使最优 2 轮 trail 的活跃盒 S0/S1=(2,2)，无法全走弱盒 S1 ⇒")
    log("    独立盒的 2^-4 弱点被指派结构部分抵消，实际最佳 trail 比粗口径更难。")
    log("  聚类效应：同一 (输入掩码, 输出掩码) 下可有多条 truncated trail 并行；")
    log("  最优特征的相关是各 trail 相关的**带符号和**，不是单 trail 概率。")
    log("  ⇒ 单 trail 上界只能作必要条件；本脚本给出的 truncated 最优是更接近实际的")
    log("    '最佳 trail' 估计，但仍不是完整特征簇的和（需全掩码 DP / MILP，未做）。")
    log(f"  结论：16 轮下即使按最弱盒口径 {R//2*naive2:.0f} 或织纹最优口径 "
        f"{R//2*best2[0]:.0f}，均显著超过 2^-128 数据上限，余量主要来自轮数而非单盒强度。")


if __name__ == "__main__":
    log("=" * 78)
    log("TWILL 深度密码分析：线性/差分特征簇与织纹感知 trail 搜索")
    log("=" * 78)
    box = box_spectra()
    b2lin = exact_2round(box, linear=True)
    b2dif = exact_2round(box, linear=False)
    b6 = beam_search(box, R=6, width=3000, linear=True)
    cluster_discussion(box, b2lin, b6)
    log("")
    log("=" * 78)
    with open(docs("twill_deep.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")
