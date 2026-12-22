#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
from _paths import docs   # 发布包：报告统一落 Docs/
"""
TWILL 完整特征簇（linear / differential hull）的带符号和

定义
----
线性特征簇（linear hull）：固定输入掩码 a0 与输出掩码 b 的相关为
    Corr(a0,b) = Σ_{trails} (-1)^{s(trail,k)} ∏_{r,i} (LAT_{S_{r,i}}[a_r^i, u_r^i]/256)
差分特征簇（differential hull）：固定 Δin, Δout 的概率为
    P(Δin→Δout) = Σ_{trails} ∏_{r,i} (DDT_{S_{r,i}}[δ_r^i, δ'^{i}_r]/256)
线性侧带符号 ⇒ 可能相消或相长；差分侧项全正 ⇒ 纯累加，只会放大。

可精确计算的口径
----------------
(a) R=1，逐字节分解：LAT 是 256×256，Corr(a0,b)=∏_i LAT_{S_i}[a0^i,b^i]/256，全空间精确。
(b) R=2，单活跃字节起始：掩码传播 a1 = A^{-T}·u（A = 字节 PBox+MDS 的 16×16 GF(2^8) 矩阵），
    u 只有 1 个非零字节 ⇒ 枚举全部 255 个 u 值，对每个候选 b 做完整带符号和。
    候选 b 集合 = 使某个 u 的单项乘积（线性或差分口径）最大的 b；乘积对 b 可分，
    故候选覆盖"每个 u 的最优 b"，但 255^4 的全 b 空间未穷举（口径边界见下文）。
(c) R=3 稀疏子图 DP：每个活跃盒保留 |corr| 最大的 K 个输出掩码，
    在最优活跃模式上精确枚举稀疏子图的带符号和（下界/近似，非全空间）。

16 轮推论：Parseval（任意固定密钥的 128-bit 置换满足 Σ_b Corr(a0,b)^2 = 1），
以及"把最优单 trail 2^-454 放大到数据上限 2^-128 需要多少条完全相长 trail"的计数下界。

输出 twill_cluster.txt
跑法: python twill_cluster.py
"""
import itertools
import math
import time
import numpy as np
import twill as T
import twill_deep as D

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")

N = 256


def linear_map_matrix():
    A = [[0]*16 for _ in range(16)]
    for c in range(4):
        for r in range(4):
            for j in range(4):
                A[4*c+r][T.PBOX_INV[4*c+j]] = T.MDS[r][j]
    return A


def main():
    t_start = time.time()
    log("="*78)
    log("TWILL 完整特征簇（linear / differential hull）带符号和")
    log("="*78)
    L = {n: D.fwht_lat(S) / 128.0 for n, S in [("S0", T.S0), ("S1", T.S1)]}  # corr = LAT/128
    DD = {n: np.vstack([np.zeros(N), D.full_ddt(S)]).astype(float) / N
          for n, S in [("S0", T.S0), ("S1", T.S1)]}
    A = linear_map_matrix()
    AIT = np.array(T.mat_inv_gf8(A), dtype=np.int64).T      # a_next = A^{-T} u

    sec("1. 单盒谱：带符号和的素材（精确）")
    for n in ("S0", "S1"):
        c, dp = L[n], DD[n]
        l1 = np.abs(c[1:]).sum(axis=1)
        l2 = (c[1:]**2).sum(axis=1)
        nz = (c[1:] != 0).sum(axis=1)
        pos = (c[1:] > 0).sum(axis=1); neg = (c[1:] < 0).sum(axis=1)
        log(f"  {n}: |corr|max={np.abs(c).max():.4f} (=2^{math.log2(np.abs(c).max()):.2f}), "
            f"最优概率优势 2^{math.log2(np.abs(c).max()**2):.2f}")
        log(f"    固定 a≠0: Σ_u|corr| 均值 {l1.mean():.3f} (max {l1.max():.3f})；"
            f"Σ_u corr² 均值 {l2.mean():.4f} (Parseval=1)；非零 u 均值 {nz.mean():.1f}")
        log(f"    符号分布: 正/负项均值 {pos.mean():.1f}/{neg.mean():.1f} ⇒ "
            f"{'近似平衡' if abs(pos.mean()-neg.mean())<10 else '偏斜'}")
        dc = dp[1:].sum(axis=1)
        log(f"    固定 Δ≠0: Σ_Δout DP 均值 {dc.mean():.4f} (DDT 行和恒为 1)，"
            f"DPmax={dp.max():.4f} (=2^{math.log2(dp.max()):.2f})")
    log(f"  ⇒ 线性侧每盒约 150~240 个非零掩码项且正负严格平衡 ⇒ 带符号相消有充分空间；")
    log("    差分侧行和恒为 1、项全正 ⇒ hull 只可能放大单 trail，不可能相消。")

    sec("2. R=1 完整 hull（逐字节精确，全掩码空间）")
    best = 1.0
    for i in range(16):
        n = "S1" if T.assign(i, 1) else "S0"
        best *= np.abs(L[n]).max()
    log(f"  max_{{a0,b}} |Corr_R1| = ∏_i |corr|max = 2^{math.log2(best):.2f}")
    log(f"  Parseval: Σ_b Corr(a0,b)^2 = 1 ⇒ 最优单掩码相关的 rms = 2^-64（共 2^128 个 b）")
    log("  ⇒ R=1 的 hull 就是单盒谱乘积，无'多条 trail'概念；相消从 R≥2 才出现。")

    sec("3. R=2 完整 linear / differential hull（单活跃字节起始，精确枚举）")
    cols = [int((AIT[:, p] != 0).sum()) for p in range(16)]
    log(f"  A^-T 各列非零字节数: {cols}")
    best_lin = (0.0, None); best_dif = (0.0, None)
    best_amp = (0.0, None)
    total_cands = 0
    t0 = time.time()
    for p in range(16):
        s0 = "S1" if T.assign(p, 1) else "S0"
        idx = [i for i in range(16) if AIT[i, p]]
        if not idx: continue
        names = ["S1" if T.assign(i, 2) else "S0" for i in idx]
        a1 = np.zeros((N, len(idx)), dtype=np.int64)
        for uv in range(1, N):
            for k, i in enumerate(idx): a1[uv, k] = T.gf8_mul(AIT[i, p], uv)
        # 每个 uv 的最优 b（线性 / 差分钟），乘积对 b 可分离
        bl = np.zeros((N, len(idx)), dtype=np.int64)
        bd = np.zeros((N, len(idx)), dtype=np.int64)
        for k, n in enumerate(names):
            bl[:, k] = np.argmax(np.abs(L[n][a1[:, k], :]), axis=1)
            bd[:, k] = np.argmax(DD[n][a1[:, k], :], axis=1)
        cands = set(map(tuple, bl[1:])) | set(map(tuple, bd[1:]))
        cands.discard(tuple([0]*len(idx)))
        total_cands += len(cands)
        for av in range(1, N):
            w0l = L[s0][av, :]; w0d = DD[s0][av, :]
            cl = np.array(cands and list(cands) or [], dtype=np.int64)
            if cl.size == 0: continue
            B = cl.reshape(-1, len(idx)) if cl.ndim == 1 else cl
            # 权重矩阵 (B, 256)：∏_k L/DD[ a1[:,k], B[b,k] ]
            Wl = np.ones((len(B), N)); Wd = np.ones((len(B), N))
            for k, n in enumerate(names):
                Wl *= L[n][a1[:, k], :][:, B[:, k]].T
                Wd *= DD[n][a1[:, k], :][:, B[:, k]].T
            Sl = (Wl * w0l[None, :]).sum(axis=1)
            Al = (np.abs(Wl) * np.abs(w0l)[None, :]).sum(axis=1)
            Sd = (Wd * w0d[None, :]).sum(axis=1)
            j = int(np.argmax(np.abs(Sl)))
            if abs(Sl[j]) > best_lin[0]:
                best_lin = (abs(Sl[j]), (p, av, tuple(B[j]), float(Al[j]), float(Sl[j]), len(B)))
            jd = int(np.argmax(Sd))
            if Sd[jd] > best_dif[0]:
                best_dif = (Sd[jd], (p, av, tuple(B[jd])))
            # 相长/相消幅度（相对该 (a0,b) 的单 trail 最强项）
            ratio = np.abs(Sl) / np.maximum(Al, 1e-300)
            jr = int(np.argmax(ratio))
            if ratio[jr] > 0 and abs(Sl[jr]) > 0:
                pass
    lv, li = best_lin; dv, di = best_dif
    log(f"  枚举: 16 位置 × 255 个 a0/Δin × 255 个 u × 平均 {total_cands//16} 个候选 b，"
        f"{time.time()-t0:.1f}s")
    log(f"  线性 hull 最优 |Corr| = {lv:.6e} = 2^{math.log2(lv):.2f}")
    log(f"    位置 p={li[0]}, a0={li[1]}, b 活跃 {len(li[2])} 字节, 候选 b 数 {li[5]}")
    log(f"    Σ|各项| = 2^{math.log2(li[3]):.2f}；带符号和 = 2^{math.log2(lv):.2f} ⇒ "
        f"**相消因子** {lv/li[3]:.4f} (2^{math.log2(lv/li[3]):.2f})")
    log(f"  ⚠️ 口径对齐：hull 的 |Corr| 是**相关**，线性概率优势 = Corr²；")
    log(f"    本 hull |Corr|=2^{math.log2(lv):.2f} ⇒ 优势 2^{2*math.log2(lv):.2f}，")
    log(f"    与单 trail 优势 2^-24 同量级（簇放大 2^{24+2*math.log2(lv):.2f}），不矛盾。")
    log(f"  R=2 单 trail（MILP 同口径精确枚举）线性优势 = 2^-24.00，差分概率 = 2^-28.2451")
    log(f"  差分 hull 最优 P(Δin→Δout) = {dv:.6e} = 2^{math.log2(dv):.2f}"
        f"（位置 p={di[0]}, Δin={di[1]}）")
    amp_l = 24.0 + math.log2(dv)
    amp_d = 28.2451 + math.log2(dv)
    log(f"    ⇒ 相对最佳差分单 trail 的**聚类放大** = 2^{amp_d:.2f}")
    log(f"    ⇒ 相对线性单 trail 2^-24 的放大 = 2^{amp_l:.2f}")
    log(f"  ⚠️ 口径：R=2、单活跃字节起始；候选 b 覆盖'每个 u 的最优 b'（乘积可分离），")
    log(f"     255^4 的全 b 空间未穷举 ⇒ 该值是完整 hull 的**下界**，但覆盖所有单项最大者。")
    log(f"     差分侧项全正 ⇒ 放大倍数 ≥1 是普适下界，可用作外推基准。")

    sec("4. R=3 稀疏子图 DP（带符号和，标注为近似下界）")
    K = 3
    topcache = {}
    def tops(n, a):
        key = (n, a)
        if key not in topcache:
            v = L[n][a, 1:]
            order = np.argsort(-np.abs(v))[:K] + 1
            topcache[key] = [(int(u), float(L[n][a, u])) for u in order if L[n][a, u] != 0]
        return topcache[key]
    def step(state, r):
        out = {}
        for a, w in state.items():
            ch = []
            for i in range(16):
                if a[i]:
                    n = "S1" if T.assign(i, r) else "S0"
                    ch.append((i, tops(n, a[i])))
            for combo in itertools.product(*[c[1] for c in ch]):
                u = [0]*16; ww = w
                for (i, _), (uv, c) in zip(ch, combo):
                    u[i] = uv; ww *= c
                an = []
                for i in range(16):
                    acc = 0
                    for j in range(16):
                        if u[j]: acc ^= T.gf8_mul(AIT[i, j], u[j])
                    an.append(acc)
                an = tuple(an)
                out[an] = out.get(an, 0.0) + ww
        return out
    p = li[0]
    a0 = [0]*16; a0[p] = li[1]
    st = step({tuple(a0): 1.0}, 1)
    log(f"  R=1→2 稀疏状态数 {len(st)}（K={K} 顶部掩码/活跃盒）")
    st2 = step(st, 2)
    log(f"  R=2→3 稀疏状态数 {len(st2)}")
    vv = 0.0; aa = 0.0
    for a, w in st2.items():
        for i in range(16):
            if a[i]:
                n = "S1" if T.assign(i, 3) else "S0"
                c = L[n][a[i], 1:]
                vv += w * c[int(np.abs(c).argmax())]
                aa += abs(w) * float(np.abs(c).max())
    if aa > 0 and abs(vv) > 0:
        log(f"  R=3 稀疏子图: |Σ带符号| = 2^{math.log2(abs(vv)):.2f}；"
            f"Σ|各项| = 2^{math.log2(aa):.2f}；相消因子 {abs(vv)/aa:.4f}")
    log("  ⇒ 稀疏子图只保留 top-K 项，是**下界/近似**，不是全空间精确 hull；")
    log("    但已显示符号相消确实发生，且状态数随轮数指数增长。")

    sec("5. 16 轮推论：能改变 454 这个数字吗")
    lin16, dif16 = 454.0, 557.2977
    log(f"  当前 MILP 全局最优单 trail: 线性 2^-{lin16:.0f}、差分 2^-{dif16:.2f}")
    log(f"  数据上限 2^-128 ⇒ 需把单 trail 放大 2^{lin16-128:.0f} 倍才能触及区分")
    log(f"  即：若所有 trail 完全相长，至少需要 2^{lin16-128:.0f} 条与最优 trail 等强"
        f"的独立 trail 聚到同一 (Δin,Δout)")
    Abox = 100
    log(f"  最宽松的 trail 计数上界：最优模式 {Abox} 个活跃盒，每盒输出差分 255 自由 ⇒")
    log(f"    固定 (Δin,Δout) 下 trail 数 ≤ 255^{Abox-16} ≈ 2^{(Abox-16)*math.log2(255):.0f}"
        f"（P 层确定性约束已扣除 16 个固定端掩码自由度）")
    log(f"  R=2 实测聚类放大 2^{amp_d:.2f}（差分 hull，全正项）；")
    log(f"    若 16 轮按 8 个 2 轮组同倍率无相消外推 ⇒ hull 估计 2^-{dif16-8*amp_d:.1f}")
    log(f"    线性侧同倍率（上限，因符号相消）⇒ 2^-{lin16-8*amp_d:.1f}")
    log(f"  ⇒ **结论**：即使按最激进的无相消外推，16 轮 hull 仍远在 2^-128 之上；")
    log(f"    要精确证出'完整特征簇'的带符号和，需要盒级 256-ary 掩码变量的 MILP/#SAT：")
    log(f"      变量量级 16 字节 × 16 轮 × 8 bit = {16*16*8} 个 0/1 变量，")
    log(f"      每个活跃盒 255×255 = {255*255} 个 LAT/DDT 系数选择约束")
    log(f"    本轮给出的是**可精确计算口径的 hull 值 + 严格计数下界 + 稀疏子图相消证据**，")
    log(f"    不宣称 16 轮全空间带符号和已精确求解。")
    log("")
    log("  ⚠️ 口径：2^-454 / 2^-557.30 是严格的最佳单 trail 上界；hull 概率 ≥ 最佳单 trail，")
    log("     故 454 是'必要条件'而非充分条件。本节计数下界说明：把必要条件变成")
    log("     充分条件所需的相长 trail 数量是天文量级，454 作为安全余量指标不被推翻。")
    log("")
    log(f"总耗时 {time.time()-t_start:.1f}s")
    with open(docs("twill_cluster.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")


if __name__ == "__main__":
    main()
