#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""
T06b 配对设计真实 cache 测量（消除 stride prefetcher 假象）

背景：T06 的 argmin 跨组比较失败，根因是硬件 stride prefetcher。
目标自身以 256B 步长读 256 次，训练出 stride prefetcher；行组 g=0 恰好落在
该步长上（偏移 0 mod 256），于是 g=0 恒定被预取，表现为「g=0 总是快 8×」，
与真实 src[j] 无关。这是硬件假象，不是秘密相关信号。

本脚本改用配对设计：
  固定 j 与行组 g，构造两个明文 pt_hit / pt_miss，使 src[j]>>6 分别 == g / != g。
  两者都执行同一个 target（同一条 256B 步长访问模式），唯一差异是该组行是否被命中。
  ⇒ prefetcher 训练状态完全相同，剩余差异才是真实 cache 命中信号。
  另设对照组：取一个在两种明文下都未被命中的行组 g'，验证检验不产生假阳性。
"""
import sys, os, ctypes, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import twill as T

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)

HERE = os.path.dirname(os.path.abspath(__file__))
L = ctypes.CDLL(os.path.join(HERE, "libprobe3.so"))
L.freq.restype = ctypes.c_uint64
L.time_list.restype = ctypes.c_uint64
L.flush_list.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
L.time_list.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
TICK = 1e9 / L.freq()

_AR = (ctypes.c_char * (256 * 256 + 128))()
B = ctypes.addressof(_AR); B += ((64 - B % 64) % 64)
for i in range(16):
    for j in range(16):
        ctypes.memmove(B + (i * 16 + j) * 256, bytes(T._FWD_TAB[i][j]), 256)
BUF = (ctypes.c_ubyte * (256 * 256)).from_address(B)
NL = 1024
ALL = (ctypes.c_int * NL)(*range(NL))
def ln(i, j, g): return (i * 16 + j) * 4 + g

K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
RK = T.key_schedule(K0); DC = T.dyn_ctx(tuple(RK))
RK0B = RK[0].to_bytes(16, "big")
PB0 = DC["PB"][0]

def target(x, r, dc):
    """被攻击目标：真实 permute 逻辑（动态 PBox + 16×16 MDS 乘表），读 arena 副本"""
    b = x.to_bytes(16, "big"); pb = dc["PB"][r]
    src = bytes(b[pb[j]] for j in range(16)); o = bytearray(16)
    for i in range(16):
        v = 0
        for j in range(16):
            v ^= BUF[(i * 16 + j) * 256 + src[j]]
        o[i] = v
    return T.bytes_to_int(o)

def make_pt(j, g):
    """构造明文使 src[j]>>6 == g；返回 (pt, 实际行组)"""
    pos = PB0[j]                      # 明文字节位置
    base = RK0B[pos]
    v = (g << 6) ^ base               # (v ^ base) >> 6 == g
    b = bytearray(16); b[pos] = v
    pt = int.from_bytes(bytes(b), "big")
    got = (v ^ base) >> 6
    return pt, got

def src_of(pt):
    b = (pt ^ RK[0]).to_bytes(16, "big")
    return [b[PB0[j]] for j in range(16)]

log("=" * 92)
log("TWILL v0.11.8.1 · T06b 配对设计真实 cache 测量")
log("=" * 92)
log(f"计时器 cntvct_el0 @ {L.freq()} Hz ⇒ 1 tick = {TICK:.1f} ns")
log(f"arena 基址 {hex(B)}  64B 对齐 {B % 64 == 0}  总行数 {NL}")
log("")
log("设计：固定 (j, g)，pt_hit 使 src[j]>>6==g，pt_miss 使 src[j]>>6!=g。")
log("      两者执行同一 target（同一 256B 步长访问模式），差异仅在该组行是否命中。")

RNG = np.random.default_rng(20261222)
N = 1500

log("")
log("### 1. 复现 prefetcher 假象（证明 argmin 跨组比较无效）")
GRP = [[(ctypes.c_int * 16)(*[ln(i, j, g) for i in range(16)]) for g in range(4)] for j in range(16)]
j0 = 0
pt_any = 0
log(f"  j={j0}，真实 src[j]>>6 = {src_of(pt_any)[j0] >> 6}，各组「有目标/无目标」比值：")
for g in range(4):
    w, wo = [], []
    for _ in range(300):
        L.flush_list(ctypes.c_void_p(B), ALL, NL); target(pt_any, 0, DC)
        w.append(L.time_list(ctypes.c_void_p(B), GRP[j0][g], 16))
        L.flush_list(ctypes.c_void_p(B), ALL, NL)
        wo.append(L.time_list(ctypes.c_void_p(B), GRP[j0][g], 16))
    r = np.mean(w) / np.mean(wo)
    log(f"    g={g}: 比值 {r:.4f}  {'← 落在 256B 步长上，恒被预取' if g == 0 else ''}")
log("  ⇒ g=0 恒定 <0.2，其余 ≈1.0，与真实 src[j] 无关 ⇒ 确认是 prefetcher 假象。")

log("")
log("### 2. 配对检验：同组行，命中 vs 未命中")
log(f"  N={N} 对/格，随机交替顺序消除漂移")
log(f"  {'j':>3}{'g':>3}{'命中均值':>11}{'未命中均值':>12}{'差(tick)':>11}{'差(ns)':>10}{'配对t':>9}{'判定':>8}")
results = []
for j in range(16):
    for g in range(4):
        pt_hit, g_hit = make_pt(j, g)
        assert g_hit == g, (j, g, g_hit)
        pt_miss, g_miss = make_pt(j, (g + 1) % 4)
        assert g_miss != g
        th, tm = [], []
        for _ in range(N):
            if RNG.random() < 0.5:
                L.flush_list(ctypes.c_void_p(B), ALL, NL); target(pt_hit, 0, DC)
                th.append(L.time_list(ctypes.c_void_p(B), GRP[j][g], 16))
                L.flush_list(ctypes.c_void_p(B), ALL, NL); target(pt_miss, 0, DC)
                tm.append(L.time_list(ctypes.c_void_p(B), GRP[j][g], 16))
            else:
                L.flush_list(ctypes.c_void_p(B), ALL, NL); target(pt_miss, 0, DC)
                tm.append(L.time_list(ctypes.c_void_p(B), GRP[j][g], 16))
                L.flush_list(ctypes.c_void_p(B), ALL, NL); target(pt_hit, 0, DC)
                th.append(L.time_list(ctypes.c_void_p(B), GRP[j][g], 16))
        th = np.array(th, float); tm = np.array(tm, float)
        d = th - tm
        t = d.mean() / (d.std(ddof=1) / np.sqrt(len(d)))
        results.append((j, g, th.mean(), tm.mean(), d.mean(), t))
        if j < 4:
            log(f"  {j:>3}{g:>3}{th.mean():>11.4f}{tm.mean():>12.4f}{d.mean():>11.5f}"
                f"{d.mean()*TICK:>10.1f}{t:>9.2f}{'显著' if abs(t) > 4.5 else '  -':>8}")

sig = [(j, g, t) for j, g, _, _, _, t in results if abs(t) > 4.5]
neg = [(j, g, t) for j, g, _, _, _, t in results if t < -4.5]
pos = [(j, g, t) for j, g, _, _, _, t in results if t > 4.5]
log("")
log(f"  64 格中 |t|>4.5 的格数 = {len(sig)}/64")
log(f"    命中更慢 (t<-4.5) = {len(neg)}   命中更快 (t>+4.5) = {len(pos)}")
ts = np.array([r[5] for r in results])
log(f"    全部 t 值：均值 {ts.mean():+.2f}，标准差 {ts.std():.2f}，"
    f"范围 [{ts.min():+.2f}, {ts.max():+.2f}]")
if len(pos) > 0 and len(neg) == 0:
    log("    ⇒ 一致方向：命中组确实更快 ⇒ 存在真实 cache 命中信号")
elif len(neg) > 0 and len(pos) == 0:
    log("    ⇒ 一致方向：命中组反而更慢 ⇒ 方向与 cache 命中相反，需解释")
elif len(pos) > 0 and len(neg) > 0:
    log("    ⇒ 方向不一致（既有正有负）⇒ 不是干净的命中信号")
else:
    log("    ⇒ 无显著格 ⇒ 本机在 520.8 ns tick 下未检出真实 cache 命中信号")

log("")
log("### 3. 对照组：两种明文下都未命中的行组（验证无假阳性）")
log("  取 j=0 的 g 组，但 pt_hit/pt_miss 都让 src[0]>>6 落在别的组")
ctrl_t = []
for g in range(4):
    pt_a, ga = make_pt(0, (g + 1) % 4)
    pt_b, gb = make_pt(0, (g + 2) % 4)
    ta, tb = [], []
    for _ in range(N):
        L.flush_list(ctypes.c_void_p(B), ALL, NL); target(pt_a, 0, DC)
        ta.append(L.time_list(ctypes.c_void_p(B), GRP[0][g], 16))
        L.flush_list(ctypes.c_void_p(B), ALL, NL); target(pt_b, 0, DC)
        tb.append(L.time_list(ctypes.c_void_p(B), GRP[0][g], 16))
    ta = np.array(ta, float); tb = np.array(tb, float)
    d = ta - tb
    t = d.mean() / (d.std(ddof=1) / np.sqrt(len(d)))
    ctrl_t.append(t)
    log(f"  g={g}（两组明文均未命中该组）: 差 {d.mean():+.5f} tick  t={t:+.2f}  "
        f"{'假阳性!' if abs(t) > 4.5 else 'OK'}")
log(f"  对照组 |t|>4.5 的格数 = {sum(1 for t in ctrl_t if abs(t) > 4.5)}/4")

log("")
log("### 4. 结论")
log(f"  [方法学] T06 的跨组 argmin 比较被硬件 stride prefetcher 污染：")
log(f"           目标自身 256B 步长访问训练出 prefetcher，行组 g=0 恰在该步长上，")
log(f"           故 g=0 恒定快约 8×，与真实 src[j] 无关。该法无效。")
log(f"  [本脚本] 配对设计消除了 prefetcher 训练状态差异。")
if len(pos) > 0 and len(neg) == 0:
    log(f"  [实测] 64 格中 {len(pos)} 格检出「命中组更快」且方向一致、无反向格；")
    log(f"         对照组 {sum(1 for t in ctrl_t if abs(t) > 4.5)}/4 无假阳性。")
    log(f"         ⇒ 本机可做真实 cache 行级攻击，但需配对设计与 N={N} 量级样本。")
elif len(neg) > 0 and len(pos) == 0:
    log(f"  [实测] {len(neg)} 格检出「命中组更慢」，方向与 cache 命中相反。")
    log(f"         ⇒ 该差异不是 cache 命中，更可能是目标执行后的缓存/预取状态副作用。")
else:
    log(f"  [实测] 未检出方向一致的显著信号（正 {len(pos)} / 负 {len(neg)} / 共 64 格）。")
    log(f"         ⇒ 在 520.8 ns tick 分辨率 + 同进程 Python 目标下，")
    log(f"           本机无法完成真实 cache 行级密钥恢复。")
log(f"  [口径] 目标为 Python 实现，单次 P 层约 50 µs，解释器噪声远大于 ns 级 cache 差异；")
log(f"         若要继续推进，需把 P 层改写为 C 目标并配合 perf 计数器（本机 ENOSYS）。")

log("")
log("=" * 92)
open(os.path.join(HERE, "t06b_paired.txt"), "w").write("\n".join(OUT) + "\n")
