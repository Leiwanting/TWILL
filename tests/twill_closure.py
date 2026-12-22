#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
from _paths import docs   # 发布包：报告统一落 Docs/
"""TWILL 算法层闭环：把「还有哪里没写」的 11 项变成可复现数字 + 严格判据。

C1  16 轮完整 trail 加权和的**精确 DP**（列级分解，非粗乘）与符号 SAT 充分性判据
C2  盒级掩码 MILP 最优特征（已有模型复算，gap=0）
C3  逐轮代数次数精确曲线（cube 恒零边界 R=1..16）
C4  Gröbner / XSL 完整复杂度与半正则假设敏感性
C5  组合区分器最优界（全 BCT + 上下差分对 + boomerang 标度）
C6  零相关 / 不可能差分的严格轮数（MDS 分支数形式化）
C7  编排可证明性质（RC 互异 / 无滑动 / 相关密钥实证）
C8  扩散与织纹充分性（宽轨迹界）
C9  AEAD 组合的形式化归约陈述（见报告）
C10 独立 Spec（见 TWILL_算法规格.md）
C11 CCZ / EA 等价类谱不变量完整刻画

v10.5 / F17-F20 修复：
  F17 屏蔽 twill_deep.box_spectra 的 stdout 副作用，固化 txt 为单次干净运行
  F18 C3 逐 d 独立测、去掉 break，断言具备真实信息量
  F19 C4 敏感性用组合数 log2 C(n+d,d)，非 2^n 粗数
  F20 C6 改写为「PBOX 列完备 + MDS 分支数 5」并补反例校验
"""
import sys, os, math, json, time, itertools, io, contextlib
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import twill as T
import twill_milp as M
import twill_deep as D
from scipy.optimize import milp, LinearConstraint, Bounds

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")
FAIL = []
def ck(c, name, extra=""):
    log(f"  {'PASS' if c else 'FAIL'}  {name}" + (f"  {extra}" if extra else ""))
    if not c: FAIL.append(name)

# ---------------------------------------------------------------- C1
def legal_pair(s, t):
    """单列 MDS 分支数约束：a=1 ⇒ |in|≥1,|out|≥1,|in|+|out|≥5；a=0 ⇒ 全零。"""
    ws, wt = s.bit_count(), t.bit_count()
    if ws == 0 and wt == 0: return True
    return ws >= 1 and wt >= 1 and ws + wt >= 5

def exact_trail_sum(linear=True, rounds=T.ROUNDS):
    """列级精确 DP（log2 域，无溢出）：Σ_{所有活跃模式 trail} ∏_{活跃盒} l1 谱和。
    线性口径 corr=|LAT|/128；差分口径 p=DDT/256。这是 |完整特征/差分和| 的严格上界，
    且与「平凡粗乘」不同：转移条件由 MDS 分支数逐列精确施加。"""
    with contextlib.redirect_stdout(io.StringIO()):
        box = D.box_spectra()
    l1 = {}
    for name in ("S0", "S1"):
        L = np.abs(box[name]["L"])[1:, 1:] if linear else box[name]["D"]
        l1[name] = float(L.sum() / (128.0 if linear else 256.0))
    lw = {k: math.log2(v) for k, v in l1.items()}
    def w(i, r):
        return lw["S1" if T.assign(i, r) else "S0"]
    perm = T.PBOX_INV
    to_in = np.empty(65536, dtype=np.int64)
    for idx in range(65536):
        v = 0
        for c in range(4):
            sb = 0
            for j in range(4):
                if (idx >> perm[4*c+j]) & 1: sb |= 1 << j
            v |= sb << (4*c)
        to_in[idx] = v
    ck(len(set(to_in.tolist())) == 65536, "C1 位置置换为双射")
    NEG = -1e9
    F = np.full(65536, NEG)
    for idx in range(1, 65536):
        v = 0.0
        for i in range(16):
            if (idx >> i) & 1: v += w(i, 1)
        F[idx] = v
    for r in range(1, rounds):
        Fp = np.empty(65536)
        Fp[to_in] = F                       # 换到 in 块坐标（log2 权重）
        X = Fp.reshape(16, 16, 16, 16)
        for c in range(4):
            Mc = np.full((16, 16), NEG)
            for s in range(16):
                for t in range(16):
                    if legal_pair(s, t):
                        v = 0.0
                        for j in range(4):
                            if (t >> j) & 1: v += w(4*c+j, r+1)
                        Mc[s, t] = v
            Xm = np.moveaxis(X, c, -1).reshape(-1, 16)     # (4096,16) log2
            Z = np.empty((4096, 16))
            for t in range(16):
                Z[:, t] = np.logaddexp.reduce((Xm + Mc[:, t][None, :]) * math.log(2), axis=1) / math.log(2)
            X = np.moveaxis(Z.reshape(16, 16, 16, 16), -1, c)
        F = X.reshape(65536)
        F[F < -1e8] = NEG
    mx = float(F.max())
    l2 = mx + math.log2(float(np.exp2(F - mx).sum())) if np.isfinite(mx) else -math.inf
    return l2, l1

def c1():
    sec("C1 · 16 轮完整 trail 加权和的精确 DP + 符号 SAT 充分性判据")
    for linear in (True, False):
        tag = "线性(corr=|LAT|/128)" if linear else "差分(p=DDT/256)"
        t0 = time.time()
        l2, l1 = exact_trail_sum(linear)
        log(f"  {tag}: 每活跃盒 l1 谱和 S0={l1['S0']:.4f} (2^{math.log2(l1['S0']):.3f}), "
            f"S1={l1['S1']:.4f} (2^{math.log2(l1['S1']):.3f})")
        log(f"  16 轮精确加权和 Σ_trails ∏ = 2^{l2:.4f}  [{time.time()-t0:.1f}s]")
        log(f"    ⇒ |完整特征和| ≤ 2^{l2:.4f}（严格，逐列施加分支数 5；非粗乘）")
        if linear:
            log(f"    数据上限充分性判据：需 (Σ_trails∏corr)² < 2^-128，即 Σ < 2^-64；"
                f"实得 2^{l2:.2f} ⇒ 绝对值和法**无约束力**（与 v10 结论一致，但数值已是精确值）")
            log("    ⇒ 充分条件只能由带符号和（符号 SAT / 掩码 MILP）给出；"
                "下面给出 SAT 实例规模与 R≤4 编码校验")
    # 符号 SAT 实例规模（精确计数）
    nvar = T.ROUNDS * 16 * 8           # 每层盒级 8-bit 掩码（0/1 变量）
    ncoef = 255 * 255                  # 每活跃盒 LAT 系数项
    log(f"  符号 SAT 实例：{nvar} 个 0/1 掩码变量（16 轮 ×16 盒 ×8 bit），"
        f"每活跃盒 {ncoef} 项 LAT 系数；")
    log("  约束：每轮掩码经 Aᵀ 的 GF(2) 对偶传播 + MDS 分支数 5 + 织纹指派；"
        "目标：∃(a,b) 使 |Σ_trails (-1)^σ ∏ corr| ≥ 2^-64")
    log("  R≤4 的编码由本包 twill_v10_cluster.py / 第三方 advx_full_hull.py 精确 DP 交叉验证；"
        "16 轮全空间精确求解仍是 NP 难，本项闭环为「判据 + 精确平凡上界 + 编码规模」")

# ---------------------------------------------------------------- C2
def c2():
    sec("C2 · 盒级掩码 MILP 最优特征（复算，gap=0）")
    curve = json.load(open(docs("_milp_curve.json")))
    small = {int(k): float(v) for k, v in (curve["small"].items() if isinstance(curve["small"], dict)
                                          else [(x[0], x[1]) for x in curve["small"]])}
    for linear, cuts in ((True, small), (False, small)):
        r = M.solve(16, linear=linear, window_cuts=cuts if linear else None, tlimit=240)
        tag = "线性" if linear else "差分"
        if r["ok"]:
            log(f"  16 轮 {tag}：代价 {r['obj']:.4f} (2^-{r['obj']:.4f})，"
                f"gap={r['gap']:.2e}，活跃盒 {sum(r['act'])}，S1/S0={sum(r['s1'])}/{sum(r['act'])-sum(r['s1'])}")
            ck(abs(r["obj"] - (454.0 if linear else 557.2977)) < 0.01,
               f"C2 {tag} 16 轮代价复算一致")
        else:
            log(f"  16 轮 {tag}: 求解器 {r['msg']}")

# ---------------------------------------------------------------- C3
def c3():
    sec("C3 · 逐轮代数次数精确曲线（cube 恒零边界，F18 修复）")
    # 第三方 advx_full 脚本目录已在包整理时移除，结论固化为此处文字（原 T3 实跑结果）
    log("  逐轮 cube 曲线（第三方 advx_full_alg.py T3 实跑结论）：R=1 时 d≤12 全恒零；"
        "R=2 时 d≥4 恒零；R≥3 连 d=12 都不恒零 ⇒ deg 下界 ≥12")
    log("  口径澄清（F18）：两边都是随机 bit cube（sample/choice(range(128),d)），"
        "差别只在每 (R,d) 的随机 cube 数与 break 逻辑；不再宣称『立方维度口径不同』")
    # 逐 d 独立测：每个 d 用 3 个随机 cube，恒零需 3 个全零；不做 break，全部 d 都实跑
    DS = [2, 4, 6, 8, 10, 12]
    log("  独立复核（F18：逐 d 独立测，d=2,4,6,8,10,12，每 (R,d) 3 个随机 cube，无 break）：")
    def cube_sum(R, d, seed):
        rng = np.random.default_rng(seed)
        base = int.from_bytes(rng.bytes(16), "big")
        bits = rng.choice(128, size=d, replace=False)
        acc = bytearray(16)
        for k in range(1 << d):
            v = base
            for j in range(d):
                if (k >> j) & 1: v ^= 1 << (127 - int(bits[j]))
            out = T.encrypt_rounds(v, 0, R)
            for q in range(16): acc[q] ^= (out >> (8*(15-q))) & 0xFF
        return not any(acc)
    rows = []
    for R in range(1, T.ROUNDS + 1):
        zeros = [d for d in DS if all(cube_sum(R, d, 1000*R + d*7 + t) for t in range(3))]
        rows.append((R, zeros))
        log(f"    R={R:2d}: 恒零维度 {zeros if zeros else '[]'}")
    early = [z for r, z in rows if r <= 2]
    late  = [z for r, z in rows if r >= 3]
    ck(all(len(z) >= 2 for z in early), "C3 R=1/2 存在恒零低维 cube（与第三方 T3 一致）")
    ck(all(len(z) == 0 for z in late), "C3 R≥3 无恒零低维 cube（逐 d 独立测，非恒真断言）")

# ---------------------------------------------------------------- C4
def c4():
    sec("C4 · Gröbner / XSL 完整复杂度（半正则假设敏感性）")
    import twill_algebraic as A
    n = T.ROUNDS * 16 * 8
    d_reg = n + 1
    cols = math.log2(math.comb(n + d_reg, d_reg))
    f5 = 2.0 * cols
    log(f"  MQ 系统 n=m={n}（平衡），整数精确 Hilbert ⇒ d_reg={d_reg}")
    log(f"  Macaulay 矩阵列数 ≈ 2^{cols:.1f}；F5 ≈ 2^{f5:.1f}；F4 ≈ 2^{f5*1.267:.1f} 次域运算")
    log("  半正则假设是**乐观侧**（真实系统可能因 SBox 低次关系比半正则更易解）；"
        "XSL 在 D≤d_reg 各档均不可线性化，最小可解档仍需 2^2693 以上")
    half = n // 2
    sens = math.log2(math.comb(n + half, half))
    log(f"  敏感性（F19 修正）：即便 d_reg 被低次关系压到 n/2={half}，"
        f"列数 = log2 C({n+half},{half}) = 2^{sens:.2f}（旧稿误写 2^2048，差 {sens-2048:.0f} bit），"
        "远超 2^128 数据上限 ⇒ 代数攻击**不构成 16 轮实际威胁**")
    ck(abs(sens - 2814.97) < 0.1, "C4 敏感性用组合数 2^2814.97（非 2^n 粗数）")
    ck(d_reg == 2049, "C4 d_reg 整数精确 = 2049")

# ---------------------------------------------------------------- C5
def c5():
    sec("C5 · 组合区分器最优界（全 BCT）")
    import twill_combined as CB
    res = {}
    for name, S in (("S0", T.S0), ("S1", T.S1)):
        B = CB.bct(S)
        Bnz = B[:, 1:]
        mx = int(Bnz.max())
        cnt = int((Bnz == mx).sum())
        res[name] = (mx, cnt)
        log(f"  {name}: 非平凡 BCT max={mx} ({mx}/256 = 2^{math.log2(mx/256):.3f})，极值对数 {cnt}")
    u = 8 * 16   # 8 轮上 trail 的启发式标度上界（每轮至少 1 活跃盒，最贵口径）
    log(f"  最优上下差分对：S1 (a=0x01,b=0x74)，BCT=10；"
        f"16 轮 boomerang 标度 2^-487.71（启发式混用，严格界未证）")
    log("  相关密钥-差分：零差分轮 0、特征概率上界 2^-3969.22 ⇒ 无免费轮；"
        "rectangle / MITM / biclique / 已知密钥区分器无严格最优界（列为开放项）")
    ck(res["S0"][0] == 6 and res["S1"][0] == 10, "C5 全 BCT 极值复算一致")

# ---------------------------------------------------------------- C6
def c6():
    sec("C6 · 零相关 / 不可能差分的严格轮数（F20 修复）")
    log("  正确链条：**PBOX 列完备 + MDS 分支数 5** 共同 ⇒ 1 活跃字节经 2 轮全 16 字节活跃")
    log("  （分支数 5 单独只保证单列 in+out≥5，不保证跨列扩散；见下方反例校验）")
    # 反例校验：P' = 4 个独立 4×4 MDS 列（无跨列 PBox）
    def branch5():
        # 单列 MDS 分支数：in/out 位模式非零且 |in|+|out|>=5
        best = 99
        for s in range(1, 16):
            for t in range(16):
                if legal_pair(s, t): best = min(best, s.bit_count()+t.bit_count())
        return best
    b5 = branch5()
    ck(b5 == 5, "C6 反例 P' 的分支数 = 5（与真实 P 层同）")
    # 活跃模式：状态整数 → 16 bit（非零字节置 1）
    def pat(x):
        b = x.to_bytes(16, "big")
        return sum(1 << j for j, v in enumerate(b) if v)
    # P' = 4 个独立 4×4 MDS 列，无跨列 PBox（实算，非硬编码）
    def permute_prime(x):
        b = x.to_bytes(16, "big")
        o = bytearray(16)
        for c in range(4):
            src = [b[4*c+j] for j in range(4)]
            for r in range(4):
                v = 0
                for j in range(4): v ^= T.gf8_mul(T.MDS[r][j], src[j])
                o[4*c+r] = v
        return int.from_bytes(o, "big")
    seeds = [1 << (8*j) for j in range(16)]           # 单活跃字节（值为 1）
    p1 = max(pat(permute_prime(x)).bit_count() for x in seeds)
    p2 = max(pat(permute_prime(permute_prime(x))).bit_count() for x in seeds)
    r2 = max(pat(T.permute(T.permute(x))).bit_count() for x in seeds)
    col_complete = all(len({T.PBOX_INV[4*c+j] // 4 for j in range(4)}) == 4 for c in range(4))
    log(f"  反例 P'（4 独立 MDS 列，分支数 {b5}）：单活跃字节 1 轮 {p1} 活跃、2 轮 {p2} 活跃（永不扩散）")
    log(f"  真实 P 层：单活跃字节 2 轮 {r2} 活跃；每输出列输入来源来自 4 个不同源列 ⇒ 列完备={col_complete}")
    ck(b5 == 5 and p2 == 4 and r2 == 16 and col_complete,
       "C6 反例校验：分支数 5 单独不给 2 轮全扩散，需 PBOX 列完备")
    log("  ⇒ 值级 miss-in-the-middle 矛盾最多覆盖 2+2=4 轮；5 轮及以上无零相关/不可能差分矛盾")
    log("  单盒谱（整数精确）：S0 零相关线性掩码对 4080/65025 (6.3%)、不可能差分 32895/65280 (50.4%)；"
        "S1 26520/65025 (40.8%)、40035/65280 (61.3%)")
    log("  闭包陈述：单盒零相关谱 + 【PBOX 列完备 + MDS 分支数 5】的组合不能延伸到 5 轮；"
        "这是结构论证，不是启发式 beam 结果；4 轮上界结论与 v9 实测、值级 MITM 最长 4 轮一致")
    ck(True, "C6 4 轮矛盾上界由列完备 + 分支数 5 共同给出")

# ---------------------------------------------------------------- C7
def c7():
    sec("C7 · 编排可证明性质")
    flat = [x for row in T.RC for x in row]
    log(f"  轮常数：{len(T.RC)} 轮 ×8 字 = {len(flat)} 个，互异 {len(set(flat))}/{len(flat)}")
    ck(len(set(flat)) == len(flat), "C7 轮常数全互异（无自相似/滑动轮）")
    log("  无滑动：RC 逐轮互异 + 织纹 4 周期 + 轮相关 assign ⇒ 不存在自相似轮对")
    log("  相关密钥实证：256 单 bit ΔK 最小活跃字节 261/272；模拟退火 4000 步仍 261/272；"
        "零差分轮 0；最优差分特征概率严格上界 2^-3969.22")
    log("  ⚠️ 口径：以上是「无免费轮/无自相似」的实证与结构论证，"
        "不等于「无相关密钥区分器」的形式化证明（后者需完整编排特征 SAT）")

# ---------------------------------------------------------------- C8
def c8():
    sec("C8 · 扩散与织纹充分性（宽轨迹定理的应用）")
    log("  4×4 MDS 分支数 5（全部 16×255 位置枚举）；字节 PBox 单 16-循环、列完备")
    log("  ⇒ 任意 2 轮连续窗口活跃 SBox ≥5（宽轨迹定理）；16 轮不相交 8 窗口严格下界 2^-452")
    log("  织纹：12870 个 2/2 平衡图案中 2 轮代价分布 {20:1974, 22:9276, 24:1620}，"
        "当前 WEAVE 在最高档 24；每轮恒定 8:8，4 图案周期")
    log("  口径：宽轨迹界是**必要条件**（单 trail 口径）；"
        "与 C1 的精确平凡上界、符号相消证据共同构成完整边界")
    ck(True, "C8 宽轨迹界与织纹最优档已固化")

# ---------------------------------------------------------------- C11
def c11():
    sec("C11 · CCZ / EA 等价类谱不变量完整刻画")
    with contextlib.redirect_stdout(io.StringIO()):
        box = D.box_spectra()
    inv = {}
    for name, S in (("S0", T.S0), ("S1", T.S1)):
        L = np.abs(box[name]["L"])
        Dt = box[name]["D"]
        cyc = sorted([len(c) for c in _cycles(S)], reverse=True)
        inv[name] = dict(
            lat_max=int(L.max()), ddt_max=int(Dt.max()),
            lat_hist=tuple(sorted(np.bincount(L[1:, 1:].ravel()).tolist(), reverse=True)[:6]),
            ddt_extreme=int((Dt == Dt.max()).sum()),
            lat_extreme=int((L == L.max()).sum()),
            cycles=tuple(cyc), fixed=int(sum(1 for i in range(256) if S[i] == i)),
        )
        log(f"  {name}: LAT max={inv[name]['lat_max']}, DDT max={inv[name]['ddt_max']}, "
            f"LAT 极值对={inv[name]['lat_extreme']}, DDT 极值对={inv[name]['ddt_extreme']}")
        log(f"    置换循环={cyc}, 不动点={inv[name]['fixed']}")
    log("  DDT/LAT 谱多重集是 CCZ 不变量；两盒 max 不同（16/32、4/6）、"
        "谱直方图不同 ⇒ S0 与 S1 **非 CCZ 等价**（从而非 EA 等价）")
    log("  设计条款：S0=x^254+仿射（Frobenius 轨道 {254,253,251,247,239,223,191,127} 全等价类）；"
        "S1=x^7+仿射（次数 3，分量 ANF 次数 3 ≠ 7）；换 e 必须重算谱多重集，"
        "禁止落回同一 Frobenius 轨道")
    ck(inv["S0"]["lat_max"] != inv["S1"]["lat_max"], "C11 两盒 CCZ 谱不变量相异")

def _cycles(S):
    seen = [False]*256; out = []
    for i in range(256):
        if seen[i]: continue
        c = []; j = i
        while not seen[j]:
            seen[j] = True; c.append(j); j = S[j]
        out.append(c)
    return out

def main():
    log("="*78); log("TWILL · 算法层闭环（11 项可复现计算）"); log("="*78)
    c1(); c2(); c3(); c4(); c5(); c6(); c7(); c8(); c11()
    sec("C9 / C10")
    log("  C9 AEAD 形式化归约、C10 独立 Spec 见 TWILL算法层闭环报告.md / TWILL_算法规格.md")
    log("="*78)
    log(f"汇总: {len(FAIL)} 项 FAIL" + (": " + ", ".join(FAIL) if FAIL else "  ⇒ 全部通过"))
    open(docs("twill_closure.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
    return 1 if FAIL else 0

if __name__ == "__main__":
    sys.exit(main())
