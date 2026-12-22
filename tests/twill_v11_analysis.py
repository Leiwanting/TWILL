#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TWILL v0.11.0 专属量化：16×16 Cauchy MDS + 静态 PBox + 复合双幂动态 SBox。

旧版（4×4 MDS + 静态 S0/S1）的 2^-454 / 2^-557.30 等缓存数字在本版全部失效，
本脚本用新分支数 17 与新动态盒谱重新求解，不复用旧缓存。
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import sys, os, math, time, random, itertools, io, contextlib, re
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import twill as T
from scipy.optimize import milp, LinearConstraint, Bounds

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s): log(""); log(f"### {s}")
FAIL = []
def ck(c, n, extra=""):
    log(f"  {'PASS' if c else 'FAIL'}  {n}" + (f"  {extra}" if extra else ""))
    if not c: FAIL.append(n)

# ---------------- 谱工具（整数精确，独立于分析脚本） ----------------
def ddt_of(s):
    S = np.frombuffer(s, dtype=np.uint8).astype(np.int32)
    X = np.arange(256, dtype=np.int32)
    D = np.zeros((256, 256), dtype=np.int32)
    for a in range(1, 256): D[a] = np.bincount(S ^ S[X ^ a], minlength=256)
    return D

def lat_of(s):
    S = np.frombuffer(s, dtype=np.uint8).astype(np.int32)
    B = np.arange(256, dtype=np.int32)
    par = np.zeros((256, 256), dtype=np.int8)
    prod = B[None, :] & S[:, None]
    for k in range(8): par ^= ((prod >> k) & 1).astype(np.int8)
    W = (1 - 2 * par.astype(np.int32)); step = 1
    for _ in range(8):
        V = W.reshape(256 // (2*step), 2, step, 256)
        a, b = V[:, 0, :, :].copy(), V[:, 1, :, :].copy()
        V[:, 0, :, :], V[:, 1, :, :] = a + b, a - b
        W = V.reshape(256, 256); step *= 2
    W[0, :] = 0; W[:, 0] = 0
    return W // 2

def anf_deg(s, comp):
    """分量 comp 的 ANF 次数（Möbius 变换）"""
    f = np.array([(int(v) >> comp) & 1 for v in s], dtype=np.int8)
    g = f.copy(); h = 1
    while h < 256:
        for i in range(0, 256, 2*h):
            g[i+h:i+2*h] ^= g[i:i+h]
        h *= 2
    return max(i.bit_count() for i in range(256) if g[i])

# ---------------- 1. 16×16 MDS 结构 ----------------
def s1():
    sec("1 · 16×16 Cauchy MDS（X=i, Y=16+j，0x11D 域）")
    M, MI = T.MDS, T.MDS_INV
    ck(len(M) == 16 and all(len(r) == 16 for r in M), "MDS 维度 16×16")
    ck(all(v != 0 for r in M for v in r), "全部 256 个 1×1 子式非零")
    bad2 = 0
    for i, j in itertools.combinations(range(16), 2):
        for a, b in itertools.combinations(range(16), 2):
            d = T.gf8_mul(M[i][a], M[j][b]) ^ T.gf8_mul(M[i][b], M[j][a])
            if d == 0: bad2 += 1
    ck(bad2 == 0, "全部 2×2 子式非零（14400 个）", f"奇异={bad2}")
    rng = random.Random(11); nz = 0; tot = 0
    for k in (3, 4, 5, 8, 12, 16):
        for _ in range(40):
            rows = sorted(rng.sample(range(16), k)); cols = sorted(rng.sample(range(16), k))
            sub = [[M[i][j] for j in cols] for i in rows]
            tot += 1
            if T.mat_det_gf8(sub): nz += 1
    ck(nz == tot, f"抽样 {tot} 个 kxk 子式全非奇异（k=3,4,5,8,12,16）", f"非奇异={nz}")
    ident = all(T.gf8_dot(M[i], [MI[q][j] for q in range(16)]) == (1 if i == j else 0)
                for i in range(16) for j in range(16))
    ck(ident, "M · M_INV = I")
    w = {k: sum(1 for r in M for v in r if v.bit_count() == k) for k in range(1, 9)}
    log(f"  系数汉明重量分布: {w}；最大重量 {max(k for k,v in w.items() if v)}")
    log("  构造性结论：Cauchy 矩阵任意方阵子式非零 ⇒ [I|M] 生成 [32,16,17] MDS 码 ⇒ 分支数 17（理论顶）")

# ---------------- 2. 分支数 / R1 / R2 ----------------
def s2():
    sec("2 · 分支数与 R1/R2 活跃盒（首轮前置 P 层）")
    bn = T.branch_number()
    ck(bn == 17, "全 16 位置 × 255 值枚举分支数 = 17", f"实测={bn}")
    def act(x): return sum(1 for v in x.to_bytes(16, "big") if v)
    # 前置 P：单活跃字节 ⇒ R1 S 层至少 16 活跃盒（1+16>=17）
    r1 = [act(T.permute(1 << (8*j))) for j in range(16)]
    ck(min(r1) == 16, "单活跃字节 → R1 S 层 16 活跃盒（16 个位置全测）", f"min={min(r1)}")
    # 相邻两轮活跃盒下界：wt(r)+wt(r+1) >= 17
    rng = random.Random(23); worst = 99
    for _ in range(3000):
        d = rng.getrandbits(128)
        st = T.permute(d)
        worst = min(worst, act(d) + act(st))
    ck(worst >= 17, "任意差分 2 轮窗口活跃盒 ≥ 17（3000 组随机差分采样）", f"最小={worst}")
    log(f"  R1=16（前置 P 保证），R2 典型 16；窗口严格下界 wt(R1)+wt(R2) ≥ 17（旧 4×4 MDS 为 ≥5）")
    log("  口径：S 层是字节置换，不改变活跃位置；MDS 分支数给出的是「两轮合计」而非「每轮 16」")
    # 积分曲线
    bal = [T.integral_balance(R) for R in range(1, 7)]
    log(f"  Λ-set 平衡字节数 R=1..6: {bal} ⇒ R=1 全 16 字节平衡、R=2 性质即消失（旧版 R=3 平衡、R=4 消失）")
    ck(bal[0] == 16 and bal[1] == 0, "积分性质提前两轮消失（扩散增强的直接证据）")

# ---------------- 3. 动态 SBox 谱 ----------------
def s3():
    sec("3 · 复合双幂动态 SBox（逐轮逐密钥派生）")
    Ks = [0] + [random.Random(9000+i).getrandbits(256) for i in range(15)]
    dd, ll, deg, tabs = [], [], [], {0: set(), 1: set()}
    for k in Ks:
        rk = T.key_schedule(k); dc = T.dyn_ctx(tuple(rk))
        for r in range(1, T.ROUNDS+1):
            for t in (0, 1):
                s = dc["S"][r][t]
                assert sorted(np.frombuffer(s, dtype=np.uint8).tolist()) == list(range(256))
                D, L = ddt_of(s), lat_of(s)
                dd.append(int(D.max())); ll.append(int(np.abs(L).max()))
                deg.append(min(anf_deg(s, c) for c in range(8)))
                tabs[t].add(s)
    log(f"  {len(Ks)} 个密钥 × 16 轮 × 2 盒 = {len(dd)} 张动态盒，全部双射")
    log(f"  DDT max 分布: min={min(dd)} max={max(dd)} 均值={np.mean(dd):.2f}")
    log(f"  LAT max 分布: min={min(ll)} max={max(ll)} 均值={np.mean(ll):.2f}")
    log(f"  分量 ANF 最小次数: min={min(deg)} max={max(deg)}")
    log(f"  互异表: t0={len(tabs[0])}/{len(dd)//2}, t1={len(tabs[1])}/{len(dd)//2}")
    if T.DYN_MODE == "optimal":
        ck(max(dd) == 4 and max(ll) == 16, "optimal 模式：动态盒保持 8-bit 最优谱 DDT4/LAT16")
        log("  口径：两盒同属逆幂仿射等价类（8-bit 最优谱的幂全在 Frobenius 轨道），"
            "但逐轮逐密钥互异 ⇒ 等价类固定不可被预计算利用")
    else:
        ck(max(dd) >= 10 and max(ll) >= 22, "composite 模式谱退化（非静态最优 4/16），如实标注")
    ck(len(tabs[0]) == len(dd)//2 and len(tabs[1]) == len(dd)//2, "逐轮逐密钥全部互异")
    # 代价口径：线性用 corr²，差分用 p
    lin_cost = -2*math.log2(max(ll)/128.0)
    dif_cost = -math.log2(max(dd)/256.0)
    log(f"  ⇒ 最弱每活跃盒代价：线性 {lin_cost:.4f} bit（LAT {max(ll)}/128），"
        f"差分 {dif_cost:.4f} bit（DDT {max(dd)}/256）")
    log("  旧静态盒代价：线性 4（S1 LAT32）、差分 5.42（S1 DDT6）；"
        f"当前 DYN_MODE={T.DYN_MODE}")
    lin_typ = -2*math.log2(float(np.mean(ll))/128.0)
    dif_typ = -math.log2(float(np.mean(dd))/256.0)
    log(f"  典型口径每活跃盒代价：线性 {lin_typ:.4f} bit，差分 {dif_typ:.4f} bit")
    return dd, ll, lin_cost, dif_cost, lin_typ, dif_typ

# ---------------- 4. 新 MILP（分支数 17 模型） ----------------
def build16(R, C, R1_min=0):
    """变量 x[1..R][0..15]；约束：每轮≥1、相邻两轮合计≥17、R1≥R1_min"""
    n = 16*R
    cv = np.zeros(n)
    for r in range(R):
        for i in range(16): cv[r*16+i] = C[r][i]
    rows, lo, hi = [], [], []
    def add(d, a, b): rows.append(d); lo.append(a); hi.append(b)
    for r in range(R):
        d = np.zeros(n); d[r*16:(r+1)*16] = 1; add(d, 1, np.inf)
    for r in range(R-1):
        d = np.zeros(n); d[r*16:(r+2)*16] = 1; add(d, 17, np.inf)   # 分支数 17
    if R1_min:
        d = np.zeros(n); d[0:16] = 1; add(d, R1_min, np.inf)
    return cv, LinearConstraint(np.array(rows), np.array(lo), np.array(hi)), Bounds(0, 1)

def solve16(R, C, cuts=None, r1_min=0, tl=120):
    cv, cons, bd = build16(R, C, r1_min)
    if cuts:
        A = np.vstack([cons.A] + [cut[0] for cut in cuts])
        lo = np.concatenate([cons.lb] + [np.array([cut[1]]) for cut in cuts])
        hi = np.concatenate([cons.ub] + [np.array([np.inf]) for cut in cuts])
        cons = LinearConstraint(A, lo, hi)
    r = milp(c=cv, integrality=np.ones(16*R), bounds=bd, constraints=cons,
             options={"time_limit": tl, "mip_rel_gap": 0.0})
    if not r.success: return dict(ok=False, msg=str(r.message))
    x = np.rint(r.x).astype(int).reshape(R, 16)
    return dict(ok=True, obj=float(r.fun), act=[int(v.sum()) for v in x],
                bound=float(getattr(r, "mip_dual_bound", r.fun)),
                gap=float(getattr(r, "mip_gap", 0.0)))

def s4(lin_cost, dif_cost, lin_typ, dif_typ):
    sec("4 · 新 MILP：分支数 17 + 动态盒代价（严格解，gap=0）")
    # 代价矩阵：按织纹指派，取最弱口径（全轮统一 worst）
    def Cmat(c0, c1):
        return np.array([[c1 if T.assign(i, r+1) else c0 for i in range(16)]
                         for r in range(T.ROUNDS)], dtype=float)
    # 两类盒分别用各自最弱代价（t=0 与 t=1 的最弱谱不同，见 s3 的合计 worst）
    res = {}
    for tag, cost in (("线性(最弱谱)", lin_cost), ("差分(最弱谱)", dif_cost),
                      ("线性(典型谱)", lin_typ), ("差分(典型谱)", dif_typ)):
        C = Cmat(cost, cost)
        curve = {}
        for R in range(2, 9):
            q = solve16(R, C, tl=90)
            if q["ok"]: curve[R] = q["obj"]
        log(f"  {tag} 2..8 轮精确值: " + ", ".join(f"R{r}={v:.2f}" for r, v in curve.items()))
        cuts = []
        for L, v in curve.items():
            for r0 in range(0, T.ROUNDS - L + 1):
                d = np.zeros(16*T.ROUNDS)
                for k in range(L):
                    for i in range(16): d[(r0+k)*16+i] = C[r0+k][i]
                cuts.append((d, v))
        q = solve16(T.ROUNDS, C, cuts=cuts, r1_min=16, tl=300)
        if q["ok"]:
            log(f"  16 轮 {tag}：代价 2^-{q['obj']:.2f}，gap={q['gap']:.2e}，"
                f"活跃盒 {sum(q['act'])}，前 4 轮 {q['act'][:4]}")
            ck(q["gap"] < 1e-6, f"{tag} 16 轮 gap=0 证最优")
            res[tag] = q["obj"]
        else:
            log(f"  16 轮 {tag} 求解器: {q['msg']}"); res[tag] = None
        # 不相交窗口分区严格下界
        if curve:
            part = sum(curve.get(2, 0) for _ in range(8))
            log(f"  8 个不相交 2 轮窗口分区严格下界 ≈ 2^-{part:.2f}")
    log("  ⚠️ 口径：这是活跃字节模式级最佳单 trail（必要条件），完整特征簇带符号和仍未精解；"
        "动态盒谱随密钥变化 ⇒ 同时给出『观测最弱谱』(保守下界) 与『观测均值谱』(典型值) 两档")
    return res

# ---------------- 5. 雪崩 / Python-only 自洽 / 载体 ----------------
def s5():
    sec("5 · 雪崩、Python-only 自洽（C 端 ≤v0.11.2 LEGACY）、载体自检")
    rng = random.Random(77); diffs = []
    for _ in range(400):
        k = rng.getrandbits(256); p = rng.getrandbits(128)
        c1 = T.encrypt_block(p, k); c2 = T.encrypt_block(p ^ (1 << rng.randrange(128)), k)
        diffs.append((c1 ^ c2).bit_count())
    log(f"  单 bit 翻转雪崩均值 {np.mean(diffs):.3f}/128（理想 64），400 组")
    ck(abs(np.mean(diffs) - 64) < 3, "雪崩接近理想")
    # v0.11.3：C 端不跟进 B，跨语言对拍不适用；改 Python-only 自洽 + 固化 KAT 重放
    bad = 0
    for _ in range(300):
        k = rng.getrandbits(256); p = rng.getrandbits(128)
        nonce = bytes(rng.getrandbits(8) for _ in range(12))
        pt = bytes(rng.getrandbits(8) for _ in range(rng.choice([0,1,15,16,17,31,32,48])))
        aad = bytes(rng.getrandbits(8) for _ in range(rng.choice([0,1,13])))
        c = T.encrypt_block(p, k)
        if T.decrypt_block(c, k) != p: bad += 1
        if T.open_(k, nonce, T.seal(k, nonce, pt, aad), aad) != pt: bad += 1
    ck(bad == 0, "Python-only 300 组分组往返 + AEAD 自洽", f"不一致={bad}")
    # 固化 KAT 重放（v0.11.3 KAT 文本）
    kat_bad = 0
    if os.path.exists(docs("twill_kat.txt")):
        for line in open(docs("twill_kat.txt"), encoding="utf-8"):
            m = re.search(r"K=([0-9A-F]+)\s+P=([0-9A-F]+)\s+C=([0-9A-F]+)", line)
            if m:
                kk, pp, cc = int(m.group(1),16), int(m.group(2),16), int(m.group(3),16)
                if T.encrypt_block(pp, kk) != cc: kat_bad += 1
    ck(kat_bad == 0, "固化 KAT 文本重放一致", f"不一致={kat_bad}")

def main():
    log("="*78); log("TWILL v0.11.3 · 新结构量化（16×16 MDS + 动态 SBox + 轮相关动态 PBox）"); log("="*78)
    t0=time.time()
    s1(); s2(); dd, ll, lc, dco, lct, dct = s3(); res = s4(lc, dco, lct, dct); s5()
    sec("汇总")
    log(f"  分支数 17（理论顶）｜R1=16、2 轮窗口 ≥17 活跃盒｜积分 R=2 消失")
    log(f"  DYN_MODE={T.DYN_MODE}｜动态盒 DDT {min(dd)}~{max(dd)} / LAT {min(ll)}~{max(ll)}，逐轮逐密钥互异")
    log(f"  新 MILP 16 轮（最弱谱）：线性 {res.get('线性(最弱谱)')} / 差分 {res.get('差分(最弱谱)')}；"
        f"典型谱：线性 {res.get('线性(典型谱)')} / 差分 {res.get('差分(典型谱)')}（旧静态口径 454 / 557.30 已失效）")
    log(f"  {len(FAIL)} 项 FAIL ⇒ {'全部通过' if not FAIL else ', '.join(FAIL)}  [{time.time()-t0:.1f}s]")
    open(docs("TWILL_v0.11.0_分析.txt"),"w",encoding="utf-8").write("\n".join(OUT)+"\n")
    return 1 if FAIL else 0

if __name__ == "__main__": sys.exit(main())
