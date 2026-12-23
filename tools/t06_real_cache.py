#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""
T06 真实 cache 行级攻击（Flush+Reload，实测计时）

不是预言机仿真：全部用 dc civac 真实刷缓存行 + cntvct_el0 真实计时。
目标是被测 twill.py 的 P 层乘表内容（复制进 64B 对齐 arena，地址可控）。

攻击模型
--------
攻击者与目标同进程共享内存（对攻击者最有利，与包内 full8 口径一致）：
  1. flush 目标表全部 cache 行（dc civac）
  2. 触发目标执行一次 P 层（真实 permute 逻辑，读 arena 副本）
  3. reload 每条行并计时（cntvct_el0，逐行 dsb 串行化，行序每轮随机）
  4. 热行 = 目标访问过的行 ⇒ 反推 src[j] 落在哪个 64B 行

噪声：tick = 520.8 ns 远大于单次 miss 差异，故重复 N 轮对每条行取均值。
分辨率上限：每张 256B 表 = 4 条 64B 行 ⇒ 每 src[j] 泄漏 2 bit。
"""
import sys, os, time, ctypes, random
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import twill as T

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = ctypes.CDLL(os.path.join(HERE, "libprobe3.so"))
LIB.freq.restype = ctypes.c_uint64
LIB.time_list.restype = ctypes.c_uint64
LIB.flush_list.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
LIB.touch_list.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
LIB.time_list.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
TICK_NS = 1e9 / LIB.freq()

K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
RK = T.key_schedule(K0); DC = T.dyn_ctx(tuple(RK))

log("=" * 92)
log("TWILL v0.11.8.1 · T06 真实 cache 行级攻击（Flush+Reload 实测）")
log("=" * 92)
log(f"计时器: cntvct_el0 @ {LIB.freq()} Hz ⇒ 1 tick = {TICK_NS:.1f} ns")

# ------------------------------------------------------------ arena
_AR = (ctypes.c_char * (256 * 256 + 128))()
_ARB = ctypes.addressof(_AR)
_ARB = _ARB + ((64 - _ARB % 64) % 64)
for i in range(16):
    for j in range(16):
        ctypes.memmove(_ARB + (i * 16 + j) * 256, bytes(T._FWD_TAB[i][j]), 256)
_AR_BUF = (ctypes.c_ubyte * (256 * 256)).from_address(_ARB)

def line_of(i, j, g):
    return (i * 16 + j) * 4 + g

NLINES = 16 * 16 * 4
log(f"arena 基址 = {hex(_ARB)}  64B 对齐 = {_ARB % 64 == 0}")
log(f"表布局: _FWD_TAB[i][j] → arena + (i*16+j)*256，每表 256B = 4 条 64B 行")
log(f"总行数 = {NLINES}")

def target_permute(x, r, dc):
    """被攻击目标：真实 permute 逻辑（动态 PBox + 16×16 MDS 乘表），读 arena 副本"""
    b = x.to_bytes(16, "big")
    pb = dc["PB"][r]
    src = bytes(b[pb[j]] for j in range(16))
    o = bytearray(16)
    for i in range(16):
        v = 0
        for j in range(16):
            v ^= _AR_BUF[(i * 16 + j) * 256 + src[j]]
        o[i] = v
    return T.bytes_to_int(o)

_chk = target_permute(0x00112233445566778899AABBCCDDEEFF, 0, DC)
log(f"arena 副本 permute 输出 == T.permute : {_chk == T.permute(0x00112233445566778899AABBCCDDEEFF, r=0, dc=DC)}")

# ------------------------------------------------------------ 测量
RNG = np.random.default_rng(20261222)

def measure(pt, N, r=0):
    """N 轮：flush → 目标 P 层 → 随机序 reload 全部行。返回每行均值 (NLINES,)"""
    acc = np.zeros(NLINES)
    perm = np.arange(NLINES)
    for _ in range(N):
        LIB.flush_list(ctypes.c_void_p(_ARB),
                       (ctypes.c_int * NLINES)(*range(NLINES)), NLINES)
        target_permute(pt, r, DC)
        RNG.shuffle(perm)                       # 行序随机，消除 set-aliasing 偏倚
        t = LIB.time_list(ctypes.c_void_p(_ARB),
                          (ctypes.c_int * NLINES)(*perm.tolist()), NLINES)
        acc += t
    return acc / N

def classify(per_line, j):
    """j 的 4 个行组各取 16 行均值，返回 argmin（最快 = 被访问）"""
    means = [per_line[[line_of(i, j, g) for i in range(16)]].mean() for g in range(4)]
    return int(np.argmin(means)), means

def true_src(pt, r=0):
    b = (pt ^ RK[0]).to_bytes(16, "big")
    return [b[DC["PB"][r][j]] for j in range(16)]

# ============================================================ 1
sec("1. 单行可分辨性标定（真实计时）")
one = (ctypes.c_int * 1)(line_of(0, 0, 0))
M = 64
OUTB = (ctypes.c_uint64 * 1)()
LIB.time_list_per.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
                              ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_uint64)]
def probe_line(ln, touch, n=400):
    arr = (ctypes.c_int * 1)(ln)
    res = []
    for _ in range(n):
        LIB.flush_list(ctypes.c_void_p(_ARB), (ctypes.c_int * NLINES)(*range(NLINES)), NLINES)
        if touch:
            LIB.touch_list(ctypes.c_void_p(_ARB), arr, 1)
        LIB.time_list_per(ctypes.c_void_p(_ARB), arr, 1, M, OUTB)
        res.append(OUTB[0])
    return np.array(res, float)
for g in range(4):
    ln = line_of(0, 0, g)
    h = probe_line(ln, True); c = probe_line(ln, False)
    se = np.sqrt(h.var(ddof=1) / len(h) + c.var(ddof=1) / len(c))
    d = c.mean() - h.mean()
    log(f"  行 g={g}: 热 {h.mean():.2f}±{h.std():.2f} | 冷 {c.mean():.2f}±{c.std():.2f} tick"
        f" | 差 {d:.2f} tick = {d*TICK_NS/M:.1f} ns/次 | t={d/se:.1f}")
log("  ⇒ 单行单次不可靠分辨（差值 ~3 ns/次读，tick 520.8 ns），必须多轮平均。")

# ============================================================ 2
sec("2. 分类准确率标定（走真实攻击路径）")
log("  用 target_permute 真实执行 P[0]，预测 16 个 src[j]>>6，与真值比较")
log(f"  {'N':>6}{'16位置正确':>12}{'全对率':>9}{'基线':>8}{'耗时':>9}")
calib = {}
for N in (10, 20, 50, 100, 200):
    t0 = time.time()
    ok_pos, ok_all, trials = 0, 0, 12
    for _ in range(trials):
        pt = int.from_bytes(RNG.bytes(16), "big")
        per = measure(pt, N)
        ts = true_src(pt)
        hits = sum(1 for j in range(16) if classify(per, j)[0] == (ts[j] >> 6))
        ok_pos += hits; ok_all += (hits == 16)
    el = time.time() - t0
    calib[N] = (ok_pos / (trials * 16), ok_all / trials)
    log(f"  {N:>6}{ok_pos/(trials*16)*100:>11.1f}%{ok_all/trials*100:>8.1f}%{25.0:>7.1f}%{el:>8.1f}s")
N_USE = min((n for n, (a, _) in sorted(calib.items()) if a >= 0.97), default=200)
log(f"  选定 N = {N_USE}（位置正确率 {calib[N_USE][0]*100:.1f}%，全对率 {calib[N_USE][1]*100:.1f}%）")

# ============================================================ 3
sec("3. 真实 Flush+Reload 攻击：恢复 pb_0 与 rk[0] 高 2 bit/字节")
log("  流程：flush 1024 行 → 目标执行 P[0] → 随机序 reload 测时 → 每 j 取最快行组")

log("")
log("  [3.1] 单明文验证")
pt_test = 0
per = measure(pt_test, N_USE)
pred = [classify(per, j)[0] for j in range(16)]
ts = true_src(pt_test)
n_ok = sum(1 for j in range(16) if pred[j] == (ts[j] >> 6))
log(f"    预测 = {pred}")
log(f"    真实 = {[v >> 6 for v in ts]}")
log(f"    16 位置正确数 = {n_ok}/16")

log("")
log("  [3.2] 恢复 pb_0：逐位置翻转明文字节（δ=0x40），定位变化行组")
base_pred = pred
pb0_rec = [None] * 16
queries = 1
for pos in range(16):
    pt = 0x40 << (8 * (15 - pos))
    p = [classify(measure(pt, N_USE), j)[0] for j in range(16)]; queries += 1
    ch = [j for j in range(16) if p[j] != base_pred[j]]
    if len(ch) == 1:
        pb0_rec[ch[0]] = pos
    else:
        log(f"    位置 {pos}: 变化 {ch}（非唯一）")
log(f"    查询数 = {queries}（每次 {N_USE} 轮 flush/reload）")
log(f"    恢复 pb_0 = {pb0_rec}")
log(f"    真实 pb_0 = {list(DC['PB'][0])}")
n_pb = sum(1 for j in range(16) if pb0_rec[j] == DC["PB"][0][j])
log(f"    逐位正确 = {n_pb}/16  {'PASS' if n_pb == 16 else 'PARTIAL'}")

log("")
log("  [3.3] 恢复 rk[0] 每字节高 2 bit")
hi_rec = bytearray(16)
for j in range(16):
    if pb0_rec[j] is not None:
        hi_rec[pb0_rec[j]] = base_pred[j] << 6
hi_real = bytes((RK[0] >> (8 * (15 - i))) & 0xC0 for i in range(16))
log(f"    恢复 = {hi_rec.hex().upper()}")
log(f"    真实 = {hi_real.hex().upper()}")
nbyte = sum(1 for i in range(16) if hi_rec[i] == hi_real[i])
log(f"    逐字节正确 = {nbyte}/16  ⇒ 恢复 {nbyte*2}/128 bit")

log("")
log("  [3.4] 独立重复一致性（同一明文 5 轮独立攻击）")
agree = []
for rep in range(5):
    p = [classify(measure(pt_test, N_USE), j)[0] for j in range(16)]
    agree.append(sum(1 for j in range(16) if p[j] == (true_src(pt_test)[j] >> 6)))
log(f"    5 轮 16 位置正确数 = {agree}")

# ============================================================ 4
sec("4. 攻击成本")
n_meas = queries * N_USE
log(f"  每次攻击 = {N_USE} 轮（flush {NLINES} 行 + 目标 P 层 + reload {NLINES} 行）")
log(f"  本次总轮数 = {n_meas}")
log(f"  目标执行次数 = {n_meas} 次 P 层（每次 256 次乘表查表）")
log(f"  ⇒ 恢复 pb_0 + rk[0] 高 {nbyte*2} bit 需约 {n_meas} 次目标执行")
log(f"  对比 O1/O2 预言机仿真：17/33 次查询得 128 bit。")
log(f"  真实 cache 攻击弱得多：每 src[j] 只有 2 bit 可观测（64B 行粒度），")
log(f"  且需 {N_USE} 轮平均压制 520.8 ns 计时器噪声。")

# ============================================================ 5
sec("5. 结论与口径")
log("  [实测成立] 用真实 dc civac + cntvct_el0 对 twill.py 的 P 层乘表做 Flush+Reload，")
log(f"             可恢复 P[0] 派生排列（{n_pb}/16）与 rk[0] 每字节高 2 bit（{nbyte}/16）。")
log("  [实测成立] 噪声标定：单行单次不可分辨（差值 ~3 ns/次读 vs tick 520.8 ns），")
log(f"             需 N={N_USE} 轮平均才可靠。")
log("  [口径] 攻击者与目标同进程共享内存（对攻击者最有利），与包内 full8 口径一致；")
log("         不外推跨进程 / 跨 VM / 跨核。")
log("  [口径] 信号来自「同 j 的 16 张表被同一 src[j] 索引」的 16 次命中叠加；")
log("         若实现改为每表独立索引不同字节，信号会显著减弱。")
log("  [与包内声明对照] 包内 full8 套件只探测 S 盒表，从未探测 P 层乘表；")
log("         本次是首次对该表做真实 cache 测量，证实 v0.11.7「默认恒时」只覆盖 S 层。")
log("  [未做] 完整 128 bit rk[0] 恢复（64B 行粒度只有 2 bit/字节，需跨 16 轮联立）")
log("  [未做] 跨进程 Flush+Reload、Prime+Probe、LLC 跨核")

log("")
log("=" * 92)
open(os.path.join(HERE, "t06_real_cache.txt"), "w").write("\n".join(OUT) + "\n")
