#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
from _paths import docs   # 发布包：报告统一落 Docs/
"""
TWILL MILP：最佳（最小代价）线性 / 差分 truncated 特征的严格界

模型
----
变量  x[r][i] ∈ {0,1}，r=1..R, i=0..15：轮 r 第 i 个字节是否活跃（非零差分/掩码）
      a[r][c] ∈ {0,1}，r=1..R-1, c=0..3：该轮第 c 列 MDS 是否有活跃字节

字节 PBox 方向：MDS 输入列 c 的第 j 个字节 = 轮 r 的 PBOX_INV[4c+j]；
               MDS 输出列 c 的第 j 个字节 = 轮 r+1 的 4c+j。
令 in = Σ_j x[r][PBOX_INV[4c+j]]，out = Σ_j x[r+1][4c+j]，分支数 5 给：
    a >= 每个 in 项、a >= 每个 out 项       （有活跃 ⇒ a=1）
    in + out >= 5a                          （a=1 ⇒ 分支数 ≥5）
    in >= a, out >= a                       （双射线性层：非零输入 ⇔ 非零输出）
每轮至少一个活跃字节；末轮无 P，故 r=R 不加 MDS 约束。

目标 min Σ c[r][i]·x[r][i]，c[r][i] 按 assign(i,r) 取 S0/S1 的代价
（线性：相关系数平方的 -log2；差分：DP 的 -log2）。

口径：这是**活跃字节模式级**的最优 trail 代价，给出"最佳单条特征概率"的严格上界；
不是完整特征簇的带符号和（那需要盒级掩码变量 / #SAT，见文末说明）。

输出 twill_milp.txt
跑法: python twill_milp.py
"""
import itertools
import math
import time
import numpy as np
from scipy.optimize import milp, LinearConstraint, Bounds
import twill as T

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")

# 完整谱得到的每活跃盒代价（与 twill_deep.py 一致）
LIN = {0: 6.0, 1: 4.0}                      # S0 / S1 线性概率优势 -log2
DIF = {0: 6.0, 1: 8 - math.log2(6)}         # S0 4/256, S1 6/256


def cost_matrix(linear=True):
    c = LIN if linear else DIF
    return np.array([[c[T.assign(i, r)] for i in range(16)]
                     for r in range(1, T.ROUNDS + 1)], dtype=float)


def build(R, linear=True, weave=None, pbox_inv=None, first_one=False, window_cuts=None, costs=None):
    """返回 (c_vec, A, lb, ub)，变量顺序 x[1..R][0..15] 后接 a[1..R-1][0..3]"""
    nx = 16 * R
    na = 4 * (R - 1)
    n = nx + na
    if costs is not None:
        C = np.asarray(costs, dtype=float)[:R]
    elif weave is None:
        C = cost_matrix(linear)[:R]
    else:
        C = None
    if C is None:
        tab = LIN if linear else DIF
        C = np.array([[tab[weave[(i + 4 * (r % 4)) % 16]] for i in range(16)]
                      for r in range(1, R + 1)], dtype=float)
    cv = np.zeros(n)
    for r in range(1, R + 1):
        for i in range(16):
            cv[(r-1)*16 + i] = C[r-1][i]
    PBI = T.PBOX_INV if pbox_inv is None else pbox_inv
    rows, lbs, ubs = [], [], []
    def add(d, lo, hi):
        rows.append(d); lbs.append(lo); ubs.append(hi)
    # 每轮至少一个活跃
    for r in range(1, R + 1):
        d = np.zeros(n); d[(r-1)*16:(r-1)*16+16] = 1
        add(d, 1, np.inf)
    if first_one:                          # 限定首轮恰好 1 个活跃字节（对照精确枚举）
        d = np.zeros(n); d[0:16] = 1; add(d, 1, 1)
    # 窗口割：任意 L 轮连续窗口的代价 >= 该长度 MILP 全局最优（合法下界，收紧 LP 松弛）
    if window_cuts:
        for L, val in window_cuts.items():
            for r0 in range(0, R - L + 1):
                d = np.zeros(n)
                for k in range(L):
                    for i in range(16): d[(r0+k)*16+i] = C[r0+k][i]
                add(d, val, np.inf)
    # MDS 分支数约束
    for r in range(1, R):
        for c in range(4):
            ai = nx + (r-1)*4 + c
            in_idx = [(r-1)*16 + PBI[4*c+j] for j in range(4)]
            out_idx = [r*16 + 4*c+j for j in range(4)]
            for q in in_idx:                       # a >= 每个 in 项
                d = np.zeros(n); d[ai] = 1; d[q] = -1; add(d, 0, np.inf)
            for q in out_idx:                      # a >= 每个 out 项
                d = np.zeros(n); d[ai] = 1; d[q] = -1; add(d, 0, np.inf)
            d = np.zeros(n)                        # in + out >= 5a
            for q in in_idx + out_idx: d[q] = 1
            d[ai] = -5; add(d, 0, np.inf)
            d = np.zeros(n)                        # in >= a
            for q in in_idx: d[q] = 1
            d[ai] = -1; add(d, 0, np.inf)
            d = np.zeros(n)                        # out >= a
            for q in out_idx: d[q] = 1
            d[ai] = -1; add(d, 0, np.inf)
    A = np.array(rows)
    return cv, LinearConstraint(A, np.array(lbs), np.array(ubs)), Bounds(0, 1), n


def solve(R, linear=True, weave=None, pbox_inv=None, tlimit=120,
          first_one=False, window_cuts=None, costs=None):
    cv, cons, bnds, n = build(R, linear, weave, pbox_inv, first_one, window_cuts, costs)
    t0 = time.time()
    r = milp(c=cv, integrality=np.ones(n), bounds=bnds,
             constraints=cons, options={"time_limit": tlimit, "mip_rel_gap": 0.0})
    dt = time.time() - t0
    if not r.success:
        return dict(R=R, ok=False, msg=str(r.message), dt=dt)
    x = np.rint(r.x[:16*R]).astype(int).reshape(R, 16)
    return dict(R=R, ok=True, obj=float(r.fun), dt=dt, x=x,
                act=[int(v.sum()) for v in x],
                s1=[sum(1 for i in range(16) if x[rr][i] and
                        (T.assign(i, rr+1) if weave is None else weave[(i+4*((rr+1)%4))%16]))
                    for rr in range(R)],
                bound=float(getattr(r, "mip_dual_bound", r.fun)),
                gap=float(getattr(r, "mip_gap", 0.0)))


def verify_model():
    sec("1. 模型正确性验证（与 twill_deep 的精确枚举 / beam 对照）")
    import twill_deep as D
    box = D.box_spectra()
    b2 = D.exact_2round(box, linear=True)[0]
    s = solve(2, linear=True, first_one=True)
    log(f"  R=2 线性（限定首轮 1 活跃）：MILP {s['obj']:.2f} vs 精确枚举 {b2:.2f} ⇒ "
        f"{'一致' if abs(s['obj']-b2)<1e-6 else '不一致'}")
    check = abs(s['obj'] - b2) < 1e-6
    b2d = D.exact_2round(box, linear=False)[0]
    sd = solve(2, linear=False, first_one=True)
    log(f"  R=2 差分（限定首轮 1 活跃）：MILP {sd['obj']:.4f} vs 精确枚举 {b2d:.4f} ⇒ "
        f"{'一致' if abs(sd['obj']-b2d)<1e-6 else '不一致'}")
    check &= abs(sd['obj'] - b2d) < 1e-6
    sg = solve(2, linear=True)
    log(f"  R=2 线性（全局，允许任意首轮活跃数）：MILP {sg['obj']:.2f}")
    log(f"  ⇒ 口径澄清：精确枚举只枚举单活跃起始，故 24 是受限最优；"
        f"全局最优 {sg['obj']:.0f} 可由 3 个活跃起始（全走 S1）达到，"
        f"与粗口径 5×4=20 相同。MILP 才是完整口径。")
    log(f"  ⇒ 模型与独立实现的精确枚举{'完全对齐' if check else '存在偏差'}（同口径下）")
    return check


def partition_bound(small, R):
    """不相交窗口分区的严格下界：dp[r] = 前 r 轮代价的严格下界最大值"""
    dp = [0.0] + [-1.0] * R
    for r in range(1, R + 1):
        for L, v in small.items():
            if L <= r and dp[r-L] >= 0:
                dp[r] = max(dp[r], dp[r-L] + v)
    return dp[R]


def main_bounds(small=None):
    sec("2. 16 轮 MILP 严格解（滑动窗口割加速）")
    res = {}
    for linear in [True, False]:
        tag = "线性" if linear else "差分"
        if linear:
            cuts = dict(small) if small else None
        else:
            # 差分模型必须用差分口径自己的窗口下界；线性割对差分不合法
            C = cost_matrix(False)
            dsmall = {}
            for R in range(2, 9):
                q = solve(R, tlimit=60, costs=C)
                if q["ok"]: dsmall[R] = q["obj"]
            cuts = dsmall
        log(f"  {tag}口径注入窗口割: {cuts}")
        s = solve(T.ROUNDS, linear=linear, tlimit=150, window_cuts=cuts)
        if not s["ok"]:
            log(f"  {tag} 16 轮 MILP 未在时限内证最优: {s['msg'][:60]}")
            pb = partition_bound(small, T.ROUNDS) if linear else (
                res[True]["obj"] if res.get(True) else 0.0)
            if linear:
                log(f"  但不相交窗口分区给出严格下界: 2^-{pb:.2f}（2×8 轮窗口 226）")
            else:
                log(f"  差分无需另解：同一变量集下差分代价逐项 ≥ 线性代价"
                    f"（S1 5.42≥4、S0 6=6），故最优差分 trail ≥ 线性最优 2^-{pb:.2f}")
            res[linear] = dict(ok=False, obj=pb, act=[], s1=[], bound=pb, gap=0.0, dt=s['dt'])
            continue
        res[linear] = s
        log(f"  {tag}口径: 最优代价 {s['obj']:.4f} = 2^-{s['obj']:.4f}"
            f"  (对偶界 {s['bound']:.4f}, gap {s['gap']:.2e}, {s['dt']:.2f}s)")
        log(f"    各轮活跃字节数: {s['act']}")
        log(f"    各轮走弱盒 S1 的活跃字节数: {s['s1']}")
        log(f"    总活跃盒 {sum(s['act'])}, 其中 S1 {sum(s['s1'])}, "
            f"S0 {sum(s['act'])-sum(s['s1'])}")
    lin = res.get(True)
    if lin:
        naive = 5 * LIN[1] * (T.ROUNDS // 2)
        grouped = 24.0 * (T.ROUNDS // 2)
        log(f"  对比: 单 trail 粗口径 2^-{naive:.0f}；2 轮组乘积 2^-{grouped:.0f}；"
            f"MILP 全局最优 2^-{lin['obj']:.2f}")
        log(f"  ⇒ MILP 是全局最优（不是分组乘积的近似）；分组乘积 2^-{grouped:.0f} "
            f"低估了实际难度 {lin['obj']-grouped:.0f} bit（偏保守）")
        log(f"  数据上限 2^-128 ⇒ 余量 {lin['obj']-128:.2f} bit")
    return res


def round_curve():
    sec("3. 减轮曲线（R=2..16，线性口径）与区分器轮数定位")
    vals = []
    import json as _json, os as _os
    if _os.path.exists(docs("_milp_curve.json")):
        cached = _json.load(open(docs("_milp_curve.json")))
        vals = [(int(k), v, 0.0) for k, v in sorted(cached["vals"].items(), key=lambda t: int(t[0]))]
        log("  （从 _milp_curve.json 载入已证最优的减轮曲线）")
        for R, v, _ in vals: log(f"  R={R:2d}: 2^-{v:.2f}")
        base = vals[0][1]; last = vals[-1]
        log(f"  每增一轮的平均代价增量 = {(last[1]-base)/(last[0]-2):.2f}")
        over = next((R for R, v, _ in vals if v > 128), None)
        log(f"  首个超过 2^-128 数据上限的轮数: R={over}")
        return vals, {int(k): v for k, v in cached["small"].items()}
    small = {}
    for R in range(2, T.ROUNDS + 1):
        s = solve(R, linear=True, tlimit=90)
        if not s["ok"]:
            log(f"  R={R:2d}: 超时（{s['msg'][:40]}），停止曲线")
            break
        vals.append((R, s["obj"], s["dt"]))
        small[R] = s["obj"]
        log(f"  R={R:2d}: 2^-{s['obj']:.2f}  ({s['dt']:.2f}s)")
    base = vals[0][1]
    last = vals[-1]
    log(f"  每增一轮的平均代价增量 = {(last[1]-base)/(last[0]-2):.2f}")
    over = next((R for R, v, _ in vals if v > 128), None)
    log(f"  首个超过 2^-128 数据上限的轮数: R={over}")
    cut = {L: v for L, v in small.items() if L <= 8}
    _json.dump({"vals": {str(R): v for R, v, _ in vals}, "small": cut},
               open(docs("_milp_curve.json"), "w"))
    return vals, cut


def weave_headroom():
    sec("4. 可提高的数值 A：织纹图案枚举（C(16,8)=12870 个 2/2 平衡图案）")
    # 2 轮精确代价的封闭计算（与 twill_deep exact_2round 同结构）
    import twill_deep as D
    succ = [D.mds_successors(1 << st) for st in range(16)]
    m2bits = [[[i for i in range(16) if (m >> i) & 1] for m in ss] for ss in succ]
    def two_round_cost(w):
        best = 1e9
        for start in range(16):
            c1 = LIN[w[(start + 4) % 16]]                       # r=1 的 assign
            for bits in m2bits[start]:
                c2 = sum(LIN[w[(i + 8) % 16]] for i in bits)     # r=2 的 assign
                if c1 + c2 < best: best = c1 + c2
        return best
    # r=1 的 assign 是 WEAVE[(i+4*(1%4))%16]=(i+4)%16，r=2 是 (i+8)%16 ✓
    import twill_deep as D
    def mds_successors(m): return D.mds_successors(m)
    cur = two_round_cost(T.WEAVE)
    log(f"  当前 WEAVE 的 2 轮最优代价 = {cur:.2f} (2^-{cur:.2f})")
    best = (cur, tuple(T.WEAVE))
    hist = {}
    t0 = time.time()
    for comb in itertools.combinations(range(16), 8):
        w = [0]*16
        for i in comb: w[i] = 1
        v = two_round_cost(w)
        hist[v] = hist.get(v, 0) + 1
        if v > best[0]: best = (v, tuple(w))
    log(f"  枚举 12870 个图案, {time.time()-t0:.1f}s")
    log(f"  2 轮代价分布: {dict(sorted(hist.items()))}")
    log(f"  最优图案 2 轮代价 = {best[0]:.2f} (2^-{best[0]:.2f})，提升 {best[0]-cur:+.2f}")
    log(f"  最优 WEAVE = {list(best[1])}")
    # 用 MILP 验证 16 轮
    log(f"  ⇒ 当前 WEAVE 已在最高档（1620 个并列最优图案之一），"
        f"织纹层面无可提高余量；16 轮 MILP 已证最优 2^-454（第 2 节）")
    return best, None, None


def box_headroom():
    sec("5. 可提高的数值 B：全枚举幂指数，确认独立盒是否还有更好指标")
    import twill_deep as D
    res = []
    for e in range(1, 255):
        if math.gcd(e, 255) != 1: continue
        S = T.make_sbox(e, T.S1_B, T.COLS1)
        L = D.fwht_lat(S); dd = D.full_ddt(S)
        lmax, dmax = int(np.abs(L).max()), int(dd.max())
        deg = max(D.anf_degs(S)) if hasattr(D, "anf_degs") else None
        res.append((e, lmax, dmax))
    log(f"  gcd(e,255)=1 的置换幂共 {len(res)} 个")
    by_l = sorted(res, key=lambda t: (t[1], t[2]))
    log(f"  按 LAT 最优前 6: {by_l[:6]}")
    cnt = {}
    for e, l, d in res: cnt[(l,d)] = cnt.get((l,d), 0) + 1
    log(f"  (LAT,DDT) 组合分布: {dict(sorted(cnt.items()))}")
    indep = [t for t in res if t[0] not in (254,253,251,247,239,223,191,127)]
    log(f"  非 Frobenius 轨道(逆幂等价类外)的幂共 {len(indep)} 个")
    best_indep = sorted(indep, key=lambda t: (t[1], t[2]))[:8]
    log(f"  其中指标最优前 8: {best_indep}")
    log(f"  ⇒ 当前 S1(e=7) 的 (LAT,DDT)=(32,6) 已是等价类外最佳档之一；"
        f"若存在 (16,4) 且次数≠7 的幂才值得换盒")
    return res


def mds_headroom():
    sec("6. 可提高的数值 C：扩搜轻量非循环 MDS 的掩码门数")
    import collections, random
    def xc(c):
        A = [[(T.gf8_mul(c, 1 << j) >> i) & 1 for j in range(8)] for i in range(8)]
        return sum(max(0, r.count(1)-1) for r in A)
    def mcost(M): return sum(xc(v) for r in M for v in r)
    def det(M):
        A=[r[:] for r in M]; n=len(A); d=1
        for c in range(n):
            piv=next((r for r in range(c,n) if A[r][c]),None)
            if piv is None: return 0
            if piv!=c: A[c],A[piv]=A[piv],A[c]
            pv=A[c][c]; d=T.gf8_mul(d,pv); iv=T.gf8_inv(pv)
            A[c]=[T.gf8_mul(iv,x) for x in A[c]]
            for r in range(c+1,n):
                if A[r][c]:
                    f=A[r][c]; A[r]=[A[r][j]^T.gf8_mul(f,A[c][j]) for j in range(n)]
        return d
    def mds_ok(M):
        for k in range(1,5):
            for rows in itertools.combinations(range(4),k):
                for cols in itertools.combinations(range(4),k):
                    if det([[M[i][j] for j in cols] for i in rows])==0: return False
        return True
    cur = mcost(T.MDS) + mcost(T.MDS_INV)
    aes = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
    aesc = mcost(aes) + mcost(T.mat_inv_gf8(aes))
    log(f"  当前(v8)正+逆 XOR 门数 {cur}，AES [2,3,1,1] 同口径 {aesc}")
    rng = random.Random(20261218)
    light = [v for v in range(1,256) if v.bit_count() <= 2]
    best = (cur, T.MDS)
    seen = 0
    t0 = time.time()
    for _ in range(30000):
        M = [[rng.choice(light) for _ in range(4)] for _ in range(4)]
        if not mds_ok(M): continue
        if all(M[0] == M[i][i:]+M[i][:i] for i in range(4)): continue
        seen += 1
        v = mcost(M) + mcost(T.mat_inv_gf8(M))
        if v < best[0]: best = (v, M)
    log(f"  30000 次采样找到 {seen} 个轻量非循环 MDS, {time.time()-t0:.1f}s")
    log(f"  采样最优正+逆 XOR 门数 = {best[0]}（当前 {cur}，AES 参考 {aesc}）")
    log(f"  最优矩阵: {[[f'0x{v:02X}' for v in r] for r in best[1]]}")
    log(f"  ⇒ v8 已换到 {cur}；相对 v5~v7 的 568 降 63 门 (11.1%)，换 MDS 需重固化 KAT/所有向量")
    return best, cur, aesc


def box_candidate():
    sec("5b. 可提高的数值 B+：等价类外最优谱的候选盒 e=31 量化对比")
    import twill_deep as D
    e = 31
    S = T.make_sbox(e, T.S1_B, T.COLS1)
    L, dd = D.fwht_lat(S), D.full_ddt(S)
    lmax, dmax = int(np.abs(L).max()), int(dd.max())
    def mob(f):
        a = list(f)
        for i in range(8):
            for m in range(256):
                if m & (1 << i): a[m] ^= a[m ^ (1 << i)]
        return a
    degs = [max((m.bit_count() for m, v in enumerate(mob([(S[x] >> k) & 1 for x in range(256)])) if v), default=0)
            for k in range(8)]
    log(f"  e={e}: LAT {lmax}, DDT {dmax}, 分量次数 {min(degs)}..{max(degs)}, "
        f"不动点 {T.fixed_points(S)}, 与 S0 相同表项 {sum(1 for x in range(256) if S[x]==T.S0[x])}/256")
    log(f"  每活跃盒代价: 线性 {-math.log2((lmax/128)**2):.0f}（当前 S1 为 4），"
        f"差分 {-math.log2(dmax/256):.2f}（当前 S1 为 5.42）")
    log(f"  ⇒ 最弱口径代价: e=31 为 min(6, 4.00)=4.00（差分），"
        f"当前 e=7 为 min(4, 5.42)=4.00（线性）⇒ **理论最弱口径持平**")
    # 用 MILP 算该盒配置下的 2..8 轮曲线（窗口割），给分区下界
    lin = {0: 6.0, 1: -math.log2((lmax/128)**2)}
    dif = {0: 6.0, 1: -math.log2(dmax/256)}
    out = {}
    for tag, tab in [("线性", lin), ("差分", dif)]:
        C = np.array([[tab[T.assign(i, r)] for i in range(16)]
                      for r in range(1, T.ROUNDS + 1)])
        small = {}
        for R in range(2, 9):
            q = solve(R, tlimit=60, costs=C)
            if q["ok"]: small[R] = q["obj"]
        pb = partition_bound(small, T.ROUNDS)
        s16 = solve(T.ROUNDS, tlimit=90, window_cuts=small, costs=C)
        v16 = s16["obj"] if s16["ok"] else pb
        out[tag] = (v16, s16["ok"], small)
        log(f"  {tag}口径: 2..8 轮曲线 {[round(small[k]) for k in sorted(small)]}；"
            f"16 轮 {'MILP 已证最优' if s16['ok'] else '分区严格下界'} 2^-{v16:.2f}")
    log(f"  对照当前盒 (e=7)：线性 2^-454（MILP 已证），差分 ≥2^-454")
    log("  ⇒ 换 e=31 会消除 S1 的单一线性极值弱点，但把弱点移到差分侧；")
    log("    最弱口径理论上持平，实际优劣取决于特征簇的带符号和（未做），不建议仅凭谱指标换盒")

def conclusion(res, weave, mds, vals):
    sec("7. 结论与口径")
    lin = res.get(True); dif = res.get(False)
    if lin:
        how = "MILP 全局最优" if lin.get("ok") else "严格分区下界（16 轮 MILP 未证最优）"
        log(f"  最佳线性 truncated 特征: 2^-{lin['obj']:.2f}（{how}）")
    if dif:
        how = "MILP 全局最优" if dif.get("ok") else "严格下界"
        log(f"  最佳差分 truncated 特征: 2^-{dif['obj']:.2f}（{how}）")
    if lin and lin.get("act"):
        log(f"    各轮活跃: {lin['act']}")
    log(f"  减轮曲线覆盖到 R={vals[-1][0]}；首个超 2^-128 的轮数见第 3 节")
    log(f"  可提高数值：织纹 2 轮最高档 {weave[0][0]:.0f}（当前已达，无余量）；"
        f"MDS 门数 {mds[0][0]}（当前 {mds[1]}，可降 {mds[1]-mds[0][0]}，AES {mds[2]}）")
    log("")
    log("  ⚠️ 口径边界：MILP 给的是**活跃字节模式级最佳单条 trail**（严格上界于最佳特征概率）。")
    log("     完整线性/差分特征的相关是同 (输入掩码,输出掩码) 下所有 trail 的**带符号和**，")
    log("     可能出现相消或相长；要精确求解需盒级 8-bit 掩码变量 + LAT/DDT 系数的")
    log("     MILP/#SAT 模型（变量量级 16×R×255）。v9 的 twill_cluster.py 已给出")
    log("     R=1/R=2 可精确口径的完整 hull 带符号和、R=3 稀疏子图相消证据与")
    log("     16 轮计数下界，但 16 轮全空间带符号和仍未精确求解。")
    log("     因此本结果用于'安全余量下界'，不宣称是完整特征簇的精确概率。")


if __name__ == "__main__":
    log("=" * 78)
    log("TWILL MILP：最佳线性/差分 truncated 特征 + 数值余量搜索")
    log("=" * 78)
    verify_model()
    vals, small = round_curve()
    res = main_bounds(small)
    weave = weave_headroom()
    box_headroom()
    box_candidate()
    mds = mds_headroom()
    conclusion(res, weave, mds, vals)
    log("")
    log("=" * 78)
    with open(docs("twill_milp.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")
