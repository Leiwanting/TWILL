#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T10 补充攻击面扫描（v0.13.0.0）

覆盖：弱密钥/不动点/短周期/等效密钥、Boomerang BCT、低次隐式方程、
高次差分/立方攻击（减轮）、SP800-22 子集随机性、恒时性（dudect-lite + compare_digest）、
掩码一阶分布、DFA 逐轮检出矩阵、lru_cache 时间面、模糊/属性测试、边界测试。
"""
import sys, os, time, random, hmac, hashlib, inspect
import numpy as np
from scipy import stats, special

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import twill as T

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(); log(f"### {s}")

RNG = random.Random(20261223)
K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
RK = T.key_schedule(K0)
DC = T.dyn_ctx(tuple(RK))

log("=" * 92)
log("TWILL v0.13.0.0 · T10 补充攻击面扫描")
log("=" * 92)

# ============================================================ 1
sec("1. 弱密钥 / 不动点 / 短周期 / 等效密钥")
keys = [RNG.getrandbits(256) for _ in range(200)]
rks = [T.key_schedule(k) for k in keys]
zero_rk = sum(1 for rk in rks for v in rk if v == 0)
dupe_keys = len(rks) - len({tuple(rk) for rk in rks})
dupe_within = sum(1 for rk in rks if len(set(rk)) < len(rk))
log(f"  200 个随机密钥：轮密钥为 0 的个数 = {zero_rk}；编排碰撞 = {dupe_keys}；同密钥内重复轮密钥 = {dupe_within}")
fp = 0; c2 = 0; n = 0
for i in range(20):
    k = keys[i]; rk = rks[i]
    dc = T.dyn_ctx(tuple(rk))
    for _ in range(50):
        x = RNG.getrandbits(128); n += 1
        c = T.encrypt_block(x, k, rk=rk, fault_check=False)
        if c == x: fp += 1
        if T.encrypt_block(c, k, rk=rk, fault_check=False) == x: c2 += 1
log(f"  不动点采样 {fp}/{n}；2-循环采样 {c2}/{n}（随机期望 ~{n/2**128:.1e}）")

# ============================================================ 2
sec("2. Boomerang：动态 S 盒的 BCT")
sbox = np.frombuffer(DC["S"][5][0], dtype=np.uint8)
Sinv = np.argsort(sbox).astype(np.uint8)
X = np.arange(256, dtype=np.intp)
AA = X[:, None] ^ X[None, :]
bct_max = 0; bct_sum = 0; nz = 0
for b in range(1, 256):
    Tb = Sinv[sbox ^ b]
    M = (Tb[AA] ^ Tb[None, :]) == X[:, None]
    cnt = M.sum(1)[1:]          # 排除 a=0
    bct_max = max(bct_max, int(cnt.max())); bct_sum += int(cnt.sum()); nz += len(cnt)
log(f"  BCT_max(a!=0,b!=0) = {bct_max}（平均 {bct_sum/nz:.2f}）")
log(f"  boomerang 单盒概率上界 ~ BCT_max/256 = 2^-{np.log2(256/bct_max):.2f}")

# ============================================================ 3
sec("3. 低次隐式方程（代数攻击的第一层）")
def rank_gf2(rows):
    basis = []
    for v in rows:
        while v:
            h = v.bit_length() - 1
            if h < len(basis) and basis[h]:
                v ^= basis[h]
            else:
                while len(basis) <= h: basis.append(0)
                basis[h] = v; break
    return sum(1 for v in basis if v)

for deg in (1, 2, 3):
    import itertools
    nv = 16
    monoms = [()]
    for d in range(1, deg + 1):
        monoms += list(itertools.combinations(range(nv), d))
    rows = []
    for x in range(256):
        y = int(sbox[x])
        bits = [(x >> i) & 1 for i in range(8)] + [(y >> i) & 1 for i in range(8)]
        v = 0
        for k, m in enumerate(monoms):
            if all(bits[i] for i in m):
                v |= 1 << k
        rows.append(v)
    rk_ = rank_gf2(rows)
    log(f"  deg<={deg}: 单项式 {len(monoms)}，行秩 {rk_}，零空间维数 {len(monoms)-rk_}（隐式方程数）")

# ============================================================ 4
sec("4. 高次差分 / 立方攻击（减轮）")
# S 盒代数次数（Möbius）
def anf_degree(tab):
    a = np.array(tab, dtype=np.uint8).copy()
    for i in range(8):
        idx = np.arange(256) & (1 << i)
        a = np.where(idx != 0, a ^ np.roll(a, 1 << i), a)
    deg = 0
    for i, v in enumerate(a):
        if v: deg = max(deg, bin(i).count("1"))
    return deg
log(f"  S 盒 ANF 次数 = {anf_degree(sbox)}（8-bit 理论最大 7）")

def enc_r(pt, rk, dc, R):
    st = (pt & T.MASK_B) ^ rk[0]
    if T.INITIAL_P: st = T.permute(st, r=0, dc=dc)
    for r in range(1, R + 1):
        st = T.sub_bytes(st, r=r, dc=dc)
        if r < R: st = T.permute(st, r=r, dc=dc)
        st ^= rk[r]
    return st

for R in (2, 3):
    rk = T.key_schedule(K0, rounds=R); dc = T.dyn_ctx(tuple(rk))
    hits = 0; tests = 0
    for _ in range(30):
        d = RNG.choice((4, 5, 6))
        cube = RNG.sample(range(128), d)
        cmask = 0
        for b in cube: cmask |= 1 << b
        for _rep in range(2):
            base = RNG.getrandbits(128) & ~cmask
            s = 0; idxs = range(1 << d)
            for t in range(1 << d):
                v = 0
                for j, b in enumerate(cube):
                    if (t >> j) & 1: v |= 1 << b
                s ^= enc_r((base | v) & T.MASK_B, rk, dc, R)
            if _rep == 0: s0 = s
            else:
                tests += 1
                if s == s0: hits += 1
    log(f"  R={R} 立方攻击（d=4..6，30 组）：常值 superpoly {hits}/{tests}")

# ============================================================ 5
sec("5. 随机性统计（SP 800-22 子集，CTR keystream 100 KiB）")
data = b"".join(T._ctr_stream(K0, bytes.fromhex("00112233445566778899AABB"), 6400))
bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8)).astype(np.int8)
N = len(bits); S = int(np.sum(2 * bits - 1))
log(f"  n = {N} bit")
log(f"  freq: p = {special.erfc(abs(S) / np.sqrt(N) / np.sqrt(2)):.4f}")
Mblk = 128; nb = N // Mblk
chi = 0.0
for i in range(nb):
    v = np.sum(2 * bits[i * Mblk:(i + 1) * Mblk] - 1)
    chi += (v * v) / Mblk
p = stats.chi2.sf(chi, nb)
log(f"  block-freq(m=128): chi2={chi:.2f} p = {p:.4f}")
# runs
Vobs = 1 + int(np.sum(bits[1:] != bits[:-1]))
pi = float(bits.mean())
p_run = special.erfc(abs(Vobs - 2 * N * pi * (1 - pi)) / (2 * np.sqrt(2 * N) * pi * (1 - pi)))
log(f"  runs: Vobs={Vobs} p = {p_run:.4f}")
# cumulative sums
z = np.cumsum(2 * bits - 1).astype(np.int64)
zmax = int(np.max(np.abs(z)))
from scipy.stats import norm
p_cusum = 1.0
for k in range(1, int((-zmax / np.sqrt(N)) // 4) + 1, 1): pass
p_cusum = special.erfc(zmax / (np.sqrt(2 * N)))
log(f"  cusum: zmax={zmax} p = {p_cusum:.4f}")
# serial m=2
def psi2(bits, m):
    n = len(bits); c = {}
    for i in range(n):
        pat = tuple(bits[(i + j) % n] for j in range(m)); c[pat] = c.get(pat, 0) + 1
    return (sum(v * v for v in c.values()) * (1 << m) / n - n)
for m in (2, 3):
    v = psi2(bits, m); v2 = psi2(bits, m + 1)
    p = special.gammaincc(1 << (m - 1), v / 2)  # 近似
    log(f"  serial m={m}: psi2={v:.1f} p_approx = {p:.4f}")
# approximate entropy m=2
def apen(bits, m):
    nlen = len(bits)
    def phi(mm):
        cnt = {}
        for i in range(nlen):
            pat = tuple(bits[(i + j) % nlen] for j in range(mm)); cnt[pat] = cnt.get(pat, 0) + 1
        return sum(v / nlen * np.log(v / nlen) for v in cnt.values())
    return phi(m) - phi(m + 1)
ap = apen(bits[:8192].tolist(), 2)
chi2v = 2 * 8192 * (np.log(2) - ap)
log(f"  ApEn(m=2): {ap:.4f} chi2={chi2v:.1f} p = {stats.chi2.sf(chi2v, 2):.4f}")

# ============================================================ 6
sec("6. 恒时性：静态 + dudect-lite")
src = inspect.getsource(T.open_)
log(f"  open_ 用 hmac.compare_digest: {'hmac.compare_digest' in src}")
cls = [[], []]
for i in range(500):
    pt = RNG.getrandbits(128)
    w = bin(pt).count("1")
    c = 0 if w < 64 else 1
    t0 = time.perf_counter_ns()
    T.encrypt_block(pt, K0, rk=RK, fault_check=False)
    cls[c].append(time.perf_counter_ns() - t0)
a = np.array(cls[0], dtype=np.float64); b = np.array(cls[1], dtype=np.float64)
tstat = (a.mean() - b.mean()) / np.sqrt(a.var(ddof=1) / len(a) + b.var(ddof=1) / len(b))
log(f"  dudect-lite encrypt_block（按明文汉明重量分两类, n=500/类）: Welch t = {tstat:.2f}")

# ============================================================ 7
sec("7. 掩码份额的一阶分布（d=1 模拟）")
shares = []
for _ in range(2000):
    x = RNG.randrange(256); r = RNG.randrange(256)
    shares.append((r, r ^ x, x))
arr = np.array(shares, dtype=np.int64)
cor = np.corrcoef(arr[:, 0], arr[:, 2])[0, 1]
uf = np.bincount(arr[:, 0], minlength=256)
chi = ((uf - len(arr) / 256) ** 2 / (len(arr) / 256)).sum()
log(f"  share0 vs secret 相关系数 = {cor:.4f}；share0 均匀性 chi2={chi:.1f} (df=255, p={stats.chi2.sf(chi,255):.3f})")

# ============================================================ 8
sec("8. DFA 逐轮检出矩阵（注入 x_r 单字节）")
def enc_inject(pt, fpos, fval, inj_round):
    st = (pt & T.MASK_B) ^ RK[0]
    if T.INITIAL_P: st = T.permute(st, r=0, dc=DC)
    saved, sr = 0, 0
    for r in range(1, T.ROUNDS + 1):
        if r == T.ROUNDS - 2: saved, sr = st, r
        if r == inj_round:
            bb = bytearray(st.to_bytes(16, "big")); bb[fpos] ^= fval
            st = int.from_bytes(bytes(bb), "big")
        st = T.sub_bytes(st, r=r, dc=DC)
        if r < T.ROUNDS: st = T.permute(st, r=r, dc=DC)
        st ^= RK[r]
    return st & T.MASK_B

row = []
for inj in range(1, T.ROUNDS + 1):
    det = 0; tot = 0
    for _ in range(20):
        pt = RNG.getrandbits(128); fp = RNG.randrange(16); fv = RNG.randrange(1, 256)
        main = enc_inject(pt, fp, fv, inj)
        saved_r = T.ROUNDS - 2
        # 重放，取 saved（未注入前的 saved 需要干净：若 inj<=saved_r 则 saved 已污染）
        st = (pt & T.MASK_B) ^ RK[0]
        if T.INITIAL_P: st = T.permute(st, r=0, dc=DC)
        for r in range(1, inj):
            st = T.sub_bytes(st, r=r, dc=DC)
            if r < T.ROUNDS: st = T.permute(st, r=r, dc=DC)
            st ^= RK[r]
        # 若 inj 发生在 saved 之后，saved 干净；否则用“污染后的 saved”简单按主路径
        # 直接复用主路径的 mid 值：这里用 _tail_rounds 的语义判定
        if inj >= saved_r:
            st2 = (pt & T.MASK_B) ^ RK[0]
            if T.INITIAL_P: st2 = T.permute(st2, r=0, dc=DC)
            for r in range(1, saved_r):
                st2 = T.sub_bytes(st2, r=r, dc=DC)
                if r < T.ROUNDS: st2 = T.permute(st2, r=r, dc=DC)
                st2 ^= RK[r]
            chk = T._tail_rounds(st2, RK, DC, saved_r)
            ok = (main != chk)
        else:
            ok = False
        tot += 1; det += int(ok)
    row.append(det)
log(f"  inj round 1..16 检出数（每轮 20 次）：{row}")

# ============================================================ 9
sec("9. dyn_ctx lru_cache 时间面")
T.dyn_ctx.cache_clear()
t0 = time.perf_counter(); T.dyn_ctx(tuple(RK)); t_cold = time.perf_counter() - t0
t0 = time.perf_counter()
for _ in range(2000): T.dyn_ctx(tuple(RK))
t_hit = (time.perf_counter() - t0) / 2000
log(f"  冷派生 {t_cold*1e3:.1f} ms；命中 {t_hit*1e6:.2f} us；比值 {t_cold/t_hit:.1e}")

# ============================================================ 10
sec("10. 模糊 / 属性测试")
bad = 0
for _ in range(100):
    pt = RNG.getrandbits(128); k = RNG.getrandbits(256)
    if T.decrypt_block(T.encrypt_block(pt, k), k) != pt: bad += 1
log(f"  随机 100 组往返不一致 = {bad}")
# seal/open 随机长度
for _ in range(20):
    n = RNG.randrange(0, 80)
    msg = bytes(RNG.randrange(256) for _ in range(n))
    c = T.seal(K0, bytes(12), msg, b"aad")
    assert T.open_(K0, bytes(12), c, b"aad") == msg
    # 篡改检测
    cc = bytearray(c); cc[-1] ^= 1
    try:
        T.open_(K0, bytes(12), bytes(cc), b"aad"); bad += 1
    except ValueError: pass
log(f"  seal/open 随机长度 20 组 + 篡改检测：bad = {bad}")

# ============================================================ 11
sec("11. 边界测试")
errs = 0
for n in [0, 1, 15, 16, 17, 31, 32, 33, 64, 100]:
    m = bytes([i & 0xFF for i in range(n)])
    c = T.seal(K0, bytes(12), m)
    assert T.open_(K0, bytes(12), c) == m
for nl in (11, 13):
    try:
        T.seal(K0, bytes(nl), b"x"); errs += 1
    except ValueError: pass
try:
    T.open_(K0, bytes(12), b"short"); errs += 1
except ValueError: pass
try:
    next(T._ctr_stream(K0, bytes(12), (1 << 32) + 1)); errs += 1
except ValueError: pass
log(f"  长度 0..100 / nonce 11,13 / 短 sealed / CTR 溢出 拒绝：错误 {errs} 个（应 0）")

log()
log("-" * 92)
log("T10 结论：扫描完成（上列为全部实测结果）")
log("-" * 92)
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t10_extra_survey.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
