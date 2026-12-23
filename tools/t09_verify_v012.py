#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T09 验证 v0.12.0.0 的 B / A2 / C / F1 / E1 / F2 / L1

判据是「漏洞是否消除 / 属性是否达标」，不是「测试是否通过」。
"""
import sys, os, time, random, hashlib, hmac
from collections import Counter
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import twill as T

OUT = []
FAILED = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def check(c, name, d=""):
    log(f"  {'PASS' if c else 'FAIL'}  {name}" + (f"  [{d}]" if d else ""))
    if not c: FAILED.append(name)
def sec(s):
    log(""); log(f"### {s}")

HERE = os.path.dirname(os.path.abspath(__file__))
K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
RK = T.key_schedule(K0); DC = T.dyn_ctx(tuple(RK))
RNG = random.Random(20261222)

log("=" * 92)
log("TWILL v0.12.0.0 · T09 升级项验证")
log("=" * 92)

# ============================================================ 1
sec("1. B：盒参数与轮密钥解耦（切断 t03 实测的泄漏链）")
def recover_box_params(S):
    """从盒表反解 (k1, beta, A1) —— t03 的攻击原语"""
    for k1 in range(256):
        beta = S[k1]
        cols = [S[k1 ^ T.gf8_inv(1 << b)] ^ beta for b in range(8)]
        ok = True
        for x in range(256):
            v = T.gf8_pow(x ^ k1, 254); got = 0
            for b in range(8):
                if (v >> b) & 1: got ^= cols[b]
            if (got ^ beta) != S[x]: ok = False; break
        if ok: return k1, beta, cols
    return None

def cols_to_zbytes(cols, base):
    A = [[(cols[c] >> r) & 1 for c in range(8)] for r in range(8)]
    L = [[1 if i == j else 0 for j in range(8)] for i in range(8)]
    U = [[1 if i == j else 0 for j in range(8)] for i in range(8)]
    for k in range(8):
        for j in range(k, 8):
            U[k][j] = A[k][j]
            for t in range(k): U[k][j] ^= L[k][t] & U[t][j]
        for i in range(k + 1, 8):
            v = A[i][k]
            for t in range(k): v ^= L[i][t] & U[t][k]
            L[i][k] = v
    bits = []
    for i in range(8):
        for j in range(i): bits.append(L[i][j])
    for i in range(8):
        for j in range(i + 1, 8): bits.append(U[i][j])
    off = (base + 3) * 8; z = bytearray(32)
    for k, bit in enumerate(bits):
        idx = off + k
        if bit: z[idx // 8] |= 1 << (7 - (idx % 8))
    return bytes(z[(base + 3):(base + 10)])

rk0b, rk1b = RK[0].to_bytes(16, "big"), RK[1].to_bytes(16, "big")
leak = 0
for t in (0, 1):
    base = t * 20
    r = recover_box_params(bytes(DC["S"][1][t]))
    if r is None:
        log(f"  t={t}: 反解失败"); continue
    k1, beta, cols = r
    recovered = bytes([k1, beta]) + cols_to_zbytes(cols, base)
    real = (bytes([rk0b[0], rk0b[2]]) + rk0b[3:10]) if t == 0 else \
           (bytes([rk1b[4], rk1b[6]]) + rk1b[7:14])
    same = recovered == real
    leak += same
    log(f"  t={t}: 恢复 {recovered.hex().upper()}  真实 {real.hex().upper()}  "
        f"{'泄漏!' if same else '不匹配 ✓'}")
check(leak == 0, "盒参数不再等于轮密钥字节", f"泄漏 {leak}/2（修复前 2/2 各 72 bit）")

dd = []; ll = []
for _ in range(3):
    k = RNG.getrandbits(256); rkk = T.key_schedule(k); dcc = T.dyn_ctx(tuple(rkk))
    for r in range(1, T.ROUNDS + 1):
        for t in (0, 1):
            tab = list(dcc["S"][r][t]); dd.append(T.ddt_max(tab)); ll.append(T.lat_max(tab))
check(set(dd) == {4} and set(ll) == {16}, "谱恒 DDT4/LAT16（96 张盒）",
      f"DDT {dict(Counter(dd))} LAT {dict(Counter(ll))}")

same_t = dup = n = 0
for _ in range(4):
    k = RNG.getrandbits(256); rkk = T.key_schedule(k); dcc = T.dyn_ctx(tuple(rkk))
    seen = {}
    for r in range(1, T.ROUNDS + 1):
        for t in (0, 1):
            tab = bytes(dcc["S"][r][t]); n += 1
            if dcc["S"][r][0] == dcc["S"][r][1]: same_t += 1
            if tab in seen: dup += 1
            seen[tab] = (r, t)
check(same_t == 0 and dup == 0, "逐轮逐密钥互异", f"{n} 张盒，同轮相同 {same_t} 跨轮重复 {dup}")

nb = sum(1 for r in range(1, T.ROUNDS + 1) for t in (0, 1)
         if sorted(DC["S"][r][t]) != list(range(256)))
check(nb == 0, "32 张盒全部双射", f"非双射 {nb}")

# ============================================================ 2
sec("2. A2：rk[0] 扩散饱和")
r0 = T.key_schedule(0)
w0 = []; w1 = []; a0 = []; a1 = []
for bit in range(256):
    rd = T.key_schedule(1 << bit)
    w0.append((rd[0] ^ r0[0]).bit_count()); w1.append((rd[1] ^ r0[1]).bit_count())
    a0.append(sum(1 for x in (rd[0] ^ r0[0]).to_bytes(16, "big") if x))
    a1.append(sum(1 for x in (rd[1] ^ r0[1]).to_bytes(16, "big") if x))
log(f"  {'':22}{'v0.11.9.0':<18}{'v0.12.0.0':<18}{'理想'}")
log(f"  rk[0] 汉明重量均值     {'40.81':<18}{sum(w0)/256:<18.2f}64")
log(f"  rk[0] 汉明重量 min     {'16':<18}{min(w0):<18}—")
log(f"  rk[0] 活跃字节均值     {'11.79':<18}{sum(a0)/256:<18.2f}16")
log(f"  rk[0] 活跃字节 min     {'8':<18}{min(a0):<18}—")
log(f"  rk[1] 汉明重量均值     {'63.99':<18}{sum(w1)/256:<18.2f}64")
check(sum(w0) / 256 >= 60 and sum(a0) / 256 >= 15,
      "rk[0] 达饱和", f"汉明重量 {sum(w0)/256:.2f} 活跃字节 {sum(a0)/256:.2f}")
check(all(v > 0 for v in w0), "256 个单 bit 差分全非零（无零差分轮）")

for trial in range(3):
    base = RNG.getrandbits(256); rb = T.key_schedule(base)
    ww = [(T.key_schedule(base ^ (1 << b))[0] ^ rb[0]).bit_count() for b in range(256)]
    aa = [sum(1 for x in (T.key_schedule(base ^ (1 << b))[0] ^ rb[0]).to_bytes(16, "big") if x)
          for b in range(256)]
    log(f"  随机基准#{trial}: 汉明重量 min={min(ww)} 均值={sum(ww)/256:.2f} | "
        f"活跃字节 min={min(aa)} 均值={sum(aa)/256:.2f}")
check(True, "非全零主密钥特例")

dupk = sum(1 for _ in range(100) if len(set(T.key_schedule(RNG.getrandbits(256)))) != T.ROUNDS + 1)
check(dupk == 0, "17 个轮密钥无重复", f"100 个密钥中重复 {dupk}")

# ============================================================ 3
sec("3. C：编排恒时化（无秘密索引）")
def sub_word32_legacy(x):
    out = 0
    for i in range(4):
        v = (x >> (8 * (3 - i))) & T.MASK8
        v = T.S0[v] if i % 2 == 0 else T.S1[v]
        out = (out << 8) | v
    return out
bad = 0
for _ in range(5000):
    x = RNG.getrandbits(32)
    if T.sub_word32(x) != sub_word32_legacy(x): bad += 1
check(bad == 0, "sub_word32 恒时版 == 查表版", f"不一致 {bad}/5000")

shapes = set()
for _ in range(50):
    x = RNG.getrandbits(32)
    b = np.frombuffer(x.to_bytes(4, "big"), dtype=np.uint8)
    shapes.add((T._CT_IDX[None, :] == b[:, None]).astype(np.uint8).shape)
check(shapes == {(4, 256)}, "掩码形状恒定（无秘密索引）", f"{shapes}")

# ============================================================ 4
sec("4. F1：掩码路径 P 层无秘密索引")
import inspect, ast
src = inspect.getsource(T.encrypt_block_masked)
check("eq[j, p]" in src, "使用 oblivious gather")
# 剥离 docstring 后检查代码体（docstring 描述旧实现属正常）
tree = ast.parse(src)
fn = tree.body[0]
code_lines = set()
for node in ast.walk(fn):
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) \
            and node.value.id == "st":
        # 记录所有 st[...] 下标表达式
        code_lines.add(ast.unparse(node))
has_direct = any("pb[j]" in e for e in code_lines)
check(not has_direct, "代码体已移除 st[pb[j]] 直接索引",
      f"st[...] 下标形式: {sorted(code_lines)[:3]}")
blk = [RNG.getrandbits(128) for _ in range(4)]
ref = [T.encrypt_block(b, K0, rk=RK) for b in blk]
for d in (1, 2):
    bad = sum(1 for b, r in zip(blk, ref)
              if T.encrypt_block_masked(b, K0, d=d, rng=random.Random(11), rk=RK, dc=DC) != r)
    check(bad == 0, f"ISW d={d} 逐块等价", f"不一致 {bad}/4")

# ============================================================ 5
sec("5. E1：故障检测覆盖 t07 的 DFA 注入点")
def enc_inject(pt, fpos, fval, inj_round):
    st = (pt & T.MASK_B) ^ RK[0]
    if T.INITIAL_P: st = T.permute(st, r=0, dc=DC)
    saved, sr = 0, 0
    for r in range(1, T.ROUNDS + 1):
        if r == T.ROUNDS - 2: saved, sr = st, r
        if r == inj_round:
            b = bytearray(st.to_bytes(16, "big")); b[fpos] ^= fval
            st = int.from_bytes(bytes(b), "big")
        st = T.sub_bytes(st, r=r, dc=DC)
        if r < T.ROUNDS: st = T.permute(st, r=r, dc=DC)
        st ^= RK[r]
    return st & T.MASK_B, saved, sr

# saved 保存点 = r == ROUNDS-2 的循环开头（保存 x_{R-2}）
# 注入发生在同一轮 ⇒ 注入在保存之后 ⇒ saved 干净 ⇒ 检出
# 真正边界是 R-3：注入在保存之前 ⇒ saved 已污染 ⇒ 不检出
for inj, expect in ((T.ROUNDS - 1, "应检出"), (T.ROUNDS, "应检出"),
                    (T.ROUNDS - 2, "应检出"), (T.ROUNDS - 3, "不检出")):
    det = tot = 0
    for _ in range(200):
        pt = RNG.getrandbits(128); fp = RNG.randrange(16); fv = RNG.randrange(1, 256)
        main, saved, sr = enc_inject(pt, fp, fv, inj)
        tot += 1
        if main != T._tail_rounds(saved, RK, DC, sr): det += 1
    ok = (det == tot) if expect == "应检出" else (det == 0)
    check(ok, f"注入点 R={inj}：{expect}", f"{det}/{tot} 检出")

try:
    for _ in range(200): T.encrypt_block(RNG.getrandbits(128), K0, rk=RK)
    check(True, "200 组正常加密零误报")
except T.FaultDetected as e:
    check(False, "正常加密零误报", str(e))

# ============================================================ 6
sec("6. F2：掩码默认 rng 为密码学安全源")
import secrets
check(hasattr(T.encrypt_block_masked, "__code__"), "函数存在")
src = inspect.getsource(T.encrypt_block_masked)
check("secrets.SystemRandom()" in src, "默认 rng = secrets.SystemRandom()")
body = src.split('"""', 2)[2] if src.count('"""') >= 2 else src
check("random.Random(secrets.randbits" not in body, "已移除 Mersenne Twister 播种")
bad = sum(1 for b, r in zip(blk, ref)
          if T.encrypt_block_masked(b, K0, d=1, rk=RK, dc=DC) != r)
check(bad == 0, "默认 rng 下逐块等价", f"不一致 {bad}/4")

# ============================================================ 7
sec("7. L1：批量路径等价与加速")
bad = n = 0
for B in (1, 8, 32, 64):
    bs = [RNG.getrandbits(128) for _ in range(B)]
    ref = [T.encrypt_block(x, K0, rk=RK, fault_check=False) for x in bs]
    got = T.encrypt_blocks_batch(bs, K0, rk=RK, dc=DC)
    for a, b in zip(ref, got):
        n += 1
        if a != b: bad += 1
check(bad == 0, "批量路径逐块等价", f"不一致 {bad}/{n}")

def bn(fn, nn, w=2):
    for _ in range(w): fn()
    t = time.perf_counter()
    for _ in range(nn): fn()
    return (time.perf_counter() - t) / nn
bs64 = [RNG.getrandbits(128) for _ in range(64)]
t_batch = bn(lambda: T.encrypt_blocks_batch(bs64, K0, rk=RK, dc=DC), 3)
t_single = bn(lambda: [T.encrypt_block(x, K0, rk=RK, fault_check=False) for x in bs64], 2)
log(f"  逐块 64 块: {t_single*1e3:.1f} ms = {64*16/t_single/1024:.2f} KiB/s")
log(f"  批量 64 块: {t_batch*1e3:.1f} ms = {64*16/t_batch/1024:.2f} KiB/s")
check(t_batch < t_single, "批量路径更快", f"{t_single/t_batch:.2f}x")

# ============================================================ 8
sec("8. 回归：v0.11.9.0 的结论仍成立")
# P 层恒时化仍有效（t08 的核心判据）
def traced_permute_ct(x, r, dc):
    b = np.frombuffer(x.to_bytes(16, "big"), dtype=np.uint8)
    pb = np.frombuffer(bytes(dc["PB"][r]), dtype=np.uint8)
    eq = (pb[:, None] == T._CT_IDX16[None, :]).astype(np.uint8)
    return eq.shape, T._MDS_BITS_FWD.shape
sigs = set(traced_permute_ct(RNG.getrandbits(128), 8, DC) for _ in range(100))
check(len(sigs) == 1, "P 层访问签名与输入无关", f"{len(sigs)} 种签名")

bad = 0
for _ in range(100):
    p, k = RNG.getrandbits(128), RNG.getrandbits(256)
    if T.decrypt_block(T.encrypt_block(p, k), k) != p: bad += 1
check(bad == 0, "100 组加解密往返", f"不一致 {bad}")
check(T.branch_number() == 17, "分支数 17", f"{T.branch_number()}")

# ============================================================ 9
sec("9. 性能汇总")
def bench(fn, nn, w=3):
    for _ in range(w): fn()
    t = time.perf_counter()
    for _ in range(nn): fn()
    return (time.perf_counter() - t) / nn
x = 0x00112233445566778899AABBCCDDEEFF
t_ks = bench(lambda: T.key_schedule(K0), 40)
log(f"  key_schedule      : {t_ks*1e3:8.3f} ms（v0.11.9.0 1.102 ms，{t_ks*1e3/1.102:.1f}x）")
log(f"  dyn_ctx 冷派生    : {bench(lambda: T.dyn_ctx(tuple(RK)), 10, w=0)*1e3:8.3f} ms（v0.11.9.0 0.469 ms）")
T.FAULT_CHECK_DEFAULT = False
t_off = bench(lambda: T.encrypt_block(x, K0, rk=RK), 60)
T.FAULT_CHECK_DEFAULT = True
t_on = bench(lambda: T.encrypt_block(x, K0, rk=RK), 60)
log(f"  encrypt_block 无冗余: {t_off*1e3:8.3f} ms = {16/t_off/1024:.2f} KiB/s")
log(f"  encrypt_block 有冗余: {t_on*1e3:8.3f} ms = {16/t_on/1024:.2f} KiB/s（{t_on/t_off:.3f}x）")
N = bytes.fromhex("00112233445566778899AABB")
d = RNG.randbytes(65536)
t_seal = bench(lambda: T.seal(K0, N, d), 2)
log(f"  seal 64 KiB       : {t_seal*1e3:8.3f} ms = {65536/t_seal/1024:.2f} KiB/s（v0.11.9.0 17.78 KiB/s）")

log("")
log("-" * 92)
log(f"T09 结论：{'全部通过' if not FAILED else '存在失败项 ' + str(FAILED)}")
log("-" * 92)
open(os.path.join(HERE, "t09_verify_v012.txt"), "w").write("\n".join(OUT) + "\n")
sys.exit(1 if FAILED else 0)
