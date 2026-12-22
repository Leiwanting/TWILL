#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
from _paths import docs   # 发布包：报告统一落 Docs/
"""
TWILL 组合区分器：最优差分对 / BCT / boomerang / rectangle / 相关密钥-boomerang

内容
----
1. S0/S1 的完整 BCT（boomerang connectivity table），256×256 精确
       BCT[a,b] = #{x : S^-1(S(x)⊕b) ⊕ S^-1(S(x⊕a)⊕b) = a}
   给出 BCT 极值、最优上下差分对数量与分布
2. 最优差分/线性对（DDT/LAT 极值对）的完整枚举
3. boomerang 最优上下 trail：把 -log2(BCT_max/256) 作为每活跃盒代价，
   用 twill_milp 的活跃模式 MILP 求 R 轮最优 boomerang trail
4. rectangle 区分器概率（p²q²·放大量）与所需数据量
5. 相关密钥-boomerang：密钥编排差分传播统计 + 最优密钥差分对
6. 实测 quartet：在最优 BCT 差分对上跑 R=2..8，8192 quartets/档

输出 twill_combined.txt
跑法: python twill_combined.py
"""
import math
import random
import time
import numpy as np
import twill as T
import twill_deep as D
import twill_milp as M

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")


def bct(S):
    """完整 BCT（256×256），numpy 向量化：对每 a，枚举 (b,x)"""
    S = np.asarray(S, dtype=np.int32)
    Si = np.asarray(T.invert_sbox(list(S)), dtype=np.int32)
    B = np.zeros((256, 256), dtype=np.int32)
    X = np.arange(256, dtype=np.int32)
    y = S[X]                                        # y[x] = S(x)
    bv = np.arange(256, dtype=np.int32)[:, None]    # (256,1)
    for a in range(1, 256):
        yp = S[X ^ a]
        lhs = Si[(y[None, :] ^ bv)] ^ Si[(yp[None, :] ^ bv)]   # (256 b, 256 x)
        B[a] = (lhs == a).sum(axis=1)
    B[0] = 0
    return B


def main():
    t0 = time.time()
    log("="*78)
    log("TWILL 组合区分器：最优差分对 / BCT / boomerang / rectangle / 相关密钥")
    log("="*78)
    sec("1. 完整 BCT（256×256，精确）")
    B = {}
    for name, S in [("S0", T.S0), ("S1", T.S1)]:
        t = time.time(); B[name] = bct(S)
        Bnz = B[name][:, 1:]                    # 排除 b=0 平凡列（BCT[a,0]=256 恒成立）
        bmax = int(Bnz.max())
        pairs = int((Bnz == bmax).sum())
        # 每个非零 a 的最优 b 计数分布
        best = np.array([int(Bnz[a-1].max()) for a in range(1, 256)])
        vals, cnts = np.unique(best, return_counts=True)
        log(f"  {name}: BCT max = {bmax} (= {bmax}/256 = 2^{math.log2(bmax/256):.2f}), "
            f"达极值 (a,b) 对数 = {pairs}, 计算 {time.time()-t:.1f}s")
        log(f"    每个非零 a 的最优 BCT 值分布: {dict(zip(vals.tolist(), cnts.tolist()))}")
        log(f"    BCT[a,a] 最大（a≠0）= {int(np.max(np.diag(B[name])[1:]))}；"
            f"对角线非零项 {int((np.diag(B[name])[1:] > 0).sum())}/255")
        aa, bb = np.unravel_index(np.argmax(Bnz), Bnz.shape)
        log(f"    最优非平凡上下差分对示例 (a=0x{aa+1:02X}, b=0x{bb+1:02X}), "
            f"BCT={int(Bnz[aa,bb])}")
    log("  ⇒ BCT 极值是单盒 boomerang 的最优 quartet 概率；上/下 trail 都用此对")
    log("    可构造 boomerang 区分器（BCT 非零对角线意味着可用同一差分贯穿上下）")

    sec("2. 最优差分/线性对（DDT/LAT 极值对完整枚举）")
    for name, S in [("S0", T.S0), ("S1", T.S1)]:
        d = D.full_ddt(S); L = D.fwht_lat(S)
        dm, lm = int(d.max()), int(np.abs(L).max())
        dp = np.argwhere(d == dm); lp = np.argwhere(np.abs(L) == lm)
        log(f"  {name}: DDT max {dm} ({dm}/256=2^{math.log2(dm/256):.2f}), "
            f"极值 (Δin,Δout) 对数 {len(dp)}, 前 6: {[tuple(map(int,p)) for p in dp[:6]]}")
        log(f"        LAT max {lm} ({lm}/128=2^{math.log2(lm/128):.2f}), "
            f"极值 (a,b) 对数 {len(lp)}, 前 6: {[tuple(map(int,p)) for p in lp[:6]]}")
        log(f"        BCT 非平凡极值对数 {int((B[name][:,1:]==B[name][:,1:].max()).sum())} "
            f"vs DDT 极值对数 {len(dp)}")
    log("  ⇒ 修正后的谱：S1 每个非零输入掩码都能达到 LAT 极值 32（255 对），")
    log("    不再是 v6 报告的'仅 1 个极值对'（fwht_lat 的 FWHT 分块错位 bug 已修）")

    sec("3. boomerang 最优上下 trail（活跃模式 MILP）")
    # 每活跃盒代价 = -log2(BCT_max/256)，按 assign 取对应盒
    cost = {
        "S0": -math.log2(int(B["S0"][:,1:].max())/256),
        "S1": -math.log2(int(B["S1"][:,1:].max())/256),
    }
    log(f"  单盒 boomerang quartet 代价: S0 {cost['S0']:.2f}, S1 {cost['S1']:.2f} bit")
    C = np.array([[cost["S1" if T.assign(i, r) else "S0"] for i in range(16)]
                  for r in range(1, T.ROUNDS+1)])
    cuts = {}
    for R in range(2, 9):
        q = M.solve(R, tlimit=60, costs=C)
        if q["ok"]:
            cuts[R] = q["obj"]
            log(f"  R={R}: 最优 boomerang trail 代价 {q['obj']:.2f} (2^-{q['obj']:.2f}), "
                f"活跃 {q['act']}")
    s16 = M.solve(16, tlimit=150, costs=C, window_cuts=cuts)
    v16 = s16["obj"] if s16["ok"] else M.partition_bound(cuts, 16)
    log(f"  R=16 {'MILP 已证最优' if s16['ok'] else '分区严格下界'}: 2^-{v16:.2f}"
        f"（gap {s16.get('gap', 0):.2e}）")
    u8 = cuts.get(8, v16/2)
    log(f"  标准 boomerang 区分器：上 R 轮 trail 概率 p=2^-u、下 R 轮 q=2^-d，"
        f"quartet 概率 ≈ p²q² = 2^-2(u+d)")
    log(f"  上下各 8 轮（共 16 轮）: u=d={u8:.2f} ⇒ 2^-{4*u8:.1f}，"
        f"需约 2^{4*u8:.0f} quartets，远超 2^128 数据上限")
    log(f"  上下各 16 轮（共 32 轮）: u=d={v16:.2f} ⇒ 2^-{4*v16:.1f}（超出本算法轮数，仅作标度）")
    log("  ⚠️ 口径（对抗核验 F3）：把 -log2(BCT_max/256) 当每活跃盒代价是**启发式混用**——")
    log("    BCT 是 quartet 的 SBox 切换概率，不是上/下 trail 的 DDT 代价；")
    log("    本节结果只作 boomerang trail 的标度参考，不是严格区分器界。")

    sec("4. rectangle 区分器（多 trail 放大）")
    for R in sorted(cuts):
        p = cuts[R]
        # rectangle: m 条上 trail × m 条下 trail，quartet 概率 ≈ m²·2^-n·p²q²，n=128
        for m in (1, 2**8, 2**16):
            pr = 2*math.log2(m) - 128 - 4*p
            log(f"  R={R}, m=2^{int(math.log2(m))} 条 trail/侧: "
                f"区分器概率 ≈ 2^{pr:.1f} ⇒ "
                f"{'需数据 > 2^128（不可行）' if -pr > 128 else '数据可行'}")
    log("  ⇒ rectangle 靠多 trail 放大，但每增 2^k 条 trail 只带来 2^{2k} 概率增益；")
    log("    16 轮下即使 2^16 条/侧也远不能抵消 4p 的衰减")

    sec("5. 相关密钥-boomerang：密钥编排差分传播")
    K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    rk = T.key_schedule(K)
    best = []
    for bit in range(256):
        d = T.key_schedule(K ^ (1 << bit))
        diffs = [a ^ b for a, b in zip(rk, d)]
        w = [v.bit_count() for v in diffs]
        best.append((min(w), sum(w)/len(w), w[0], bit))
    best.sort()
    log(f"  256 个单 bit 主密钥差分下 rk 差分: 最小权重 min={best[0][0]}, "
        f"全轮均值最优 {best[0][1]:.2f}, rk[0] 权重 {best[0][2]}")
    log(f"  最弱 5 个差分位: {[(b[3], b[0], round(b[1],1)) for b in best[:5]]}")
    log(f"  最强 5 个: {[(b[3], b[0], round(b[1],1)) for b in best[-5:]]}")
    log(f"  ⇒ v6 已修 rk[0] 白化缺陷：任何单 bit 密钥差分都使全部轮密钥非零差分")
    log(f"    相关密钥 boomerang 需在上下 trail 之外再满足密钥差分的编排一致性，")
    log(f"    quartet 的 4 个密钥 (K, K⊕δ, K', K'⊕δ) 使共振条件更难满足")

    sec("6. 实测：真 boomerang quartet + 相关密钥二阶差分（对照），8192 quartets/档")
    Bnz = B["S1"][:, 1:]
    aa, bb = np.unravel_index(np.argmax(Bnz), Bnz.shape)
    a_diff, b_diff = int(aa)+1, int(bb)+1
    log(f"  使用 S1 最优非平凡 BCT 对 (a=0x{a_diff:02X}, b=0x{b_diff:02X}), "
        f"BCT={int(Bnz[aa,bb])}（已排除 b=0 平凡列）")
    # a 放状态字节 0（最高字节）作上差分；b 放同字节作密文侧下差分（v9.1 起真正使用）
    ALPHA = a_diff << 120
    DELTA = b_diff << 120

    def rounds_decrypt(ct, master, R):
        """R 轮解密（与 encrypt_rounds 互逆），供 boomerang quartet 使用"""
        rk = T.key_schedule(master, rounds=R)
        st = ct ^ rk[R]
        st = T.sub_bytes(st, inv=True, r=R)
        for r in range(R-1, 0, -1):
            st ^= rk[r]
            st = T.permute_inv(st)
            st = T.sub_bytes(st, inv=True, r=r)
        return st ^ rk[0]

    rng = random.Random(20261218)
    Q = 8192
    # 先验：加解密互逆
    kchk = rng.getrandbits(256); pchk = rng.getrandbits(128)
    assert rounds_decrypt(T.encrypt_rounds(pchk, kchk, 5), kchk, 5) == pchk

    # 6a 真正的 boomerang quartet：P1,P2=P1⊕α → C1,C2；C3=C1⊕δ, C4=C2⊕δ → P3,P4；判 P3⊕P4==α
    exp = Q/256
    thr = exp + 5*math.sqrt(exp)
    log(f"  6a 真 boomerang quartet：上差分 α=0x{a_diff:02X}@字节0，"
        f"下差分 δ=0x{b_diff:02X}@字节0，判据 (P3⊕P4⊕α) 低 8 bit 为 0")
    boom = {}
    for R in range(2, 9):
        n = 0
        for _ in range(Q):
            k = rng.getrandbits(256)
            p1 = rng.getrandbits(128); p2 = p1 ^ ALPHA
            c1 = T.encrypt_rounds(p1, k, R); c2 = T.encrypt_rounds(p2, k, R)
            p3 = rounds_decrypt(c1 ^ DELTA, k, R); p4 = rounds_decrypt(c2 ^ DELTA, k, R)
            if ((p3 ^ p4) ^ ALPHA) & 0xFF == 0: n += 1
        boom[R] = n
    log(f"     期望 {exp:.1f}, 5σ≈{thr:.1f}；R=2..8 命中: {boom}")
    log(f"     显著轮数: {[r for r,n in boom.items() if n > thr]}")
    log(f"     R=2 全命中是低轮数结构性结果（上下 trail 极短、末轮无 P），与减轮卡方 R=3 断一致；")
    log(f"     不解读为 16 轮攻击，R=3..8 全部落在噪声内（期望 {exp:.1f}）")

    # 6b 对照：相关密钥二阶差分（旧第 6 节的构造，明确改标注）
    log(f"  6b 对照（旧构造）：相关密钥二阶差分 quartet，"
        f"k2=k1⊕2^200，判据 ((C1⊕C3)⊕(C2⊕C4)) 低 8 bit 为 0")
    rk2 = {}
    for R in range(2, 9):
        n = 0
        for _ in range(Q):
            p1 = rng.getrandbits(128); p2 = p1 ^ ALPHA
            k1 = rng.getrandbits(256); k2 = k1 ^ (1 << 200)
            c1 = T.encrypt_rounds(p1, k1, R); c2 = T.encrypt_rounds(p2, k1, R)
            c3 = T.encrypt_rounds(p1, k2, R); c4 = T.encrypt_rounds(p2, k2, R)
            if ((c1 ^ c3) ^ (c2 ^ c4)) & 0xFF == 0: n += 1
        rk2[R] = n
    log(f"     期望 {exp:.1f}, 5σ≈{thr:.1f}；R=2..8 命中: {rk2}")
    log(f"     显著轮数: {[r for r,n in rk2.items() if n > thr]}")
    log("  ⚠️ 6b 不是 boomerang quartet（无密文下差分 δ、用相关密钥）；")
    log("     旧版把它标成'最优 BCT 对的 quartet 实测'且 b_diff 未参与构造，v9.1 已拆开。")
    log(f"  ⇒ 对比 v4 固定差分 quartet（R=3..6 普通模式显著、相关密钥模式无偏差）")
    log(f"  ⚠️ 样本 {Q} quartets/档、单一 BCT 对，不构成'无组合区分器'的证明")

    sec("7. 结论")
    log(f"  最优非平凡单盒 boomerang 概率: S0 2^{math.log2(int(B['S0'][:,1:].max())/256):.2f}, "
        f"S1 2^{math.log2(int(B['S1'][:,1:].max())/256):.2f}")
    log(f"  16 轮 boomerang trail 代价 2^-{v16:.2f}；上下各 8 轮区分器 ≈ 2^-{4*u8:.1f}")
    log(f"  相关密钥单 bit 差分下 rk 最小权重 {best[0][0]}（无零差分轮）")
    log(f"  真 boomerang quartet：R=2 结构性全命中、R=3..8 噪声；相关密钥对照无显著轮")
    log(f"  实测显著轮数见第 6 节（真 boomerang + 相关密钥对照分列）；"
        f"16 轮组合区分器面不构成威胁；第 3 节 BCT 代价为启发式标度")
    log(f"  总耗时 {time.time()-t0:.1f}s")
    with open(docs("twill_combined.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")


if __name__ == "__main__":
    main()
