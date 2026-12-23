#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T02 性能：裸分组 / CTR / SIV-AEAD / 编排 / 动态层派生 / 三后端对比"""
import sys, os, time, random, statistics
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import twill as T

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)

K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
NONCE = bytes.fromhex("00112233445566778899AABB")
RNG = random.Random(20261222)

def bench(fn, n, warm=3):
    for _ in range(warm):
        fn()
    t0 = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t0) / n

log("=" * 92)
log("TWILL v0.13.0.0 · T02 性能测试")
log("=" * 92)
log(f"平台: {os.uname().machine} / Python {sys.version.split()[0]} / numpy {__import__('numpy').__version__}")
log("")

# ------------------------------------------------------------ 1
log("### 1. 单次固定成本（每条消息/每个会话必付）")
t = bench(lambda: T.key_schedule(K0), 200)
log(f"  key_schedule (256→17×128)          : {t*1e3:8.3f} ms")
rk = T.key_schedule(K0)
T.dyn_ctx(tuple(rk))                     # 预热 lru_cache
_tt = []
for _i in range(5):                      # v0.12.1.0：每次清缓存后单独计时再取中位
    T.dyn_ctx.cache_clear()
    _t0 = time.perf_counter(); T.dyn_ctx(tuple(rk)); _tt.append(time.perf_counter() - _t0)
t = statistics.median(_tt)
log(f"  dyn_ctx 冷派生 (16 轮×2 盒+17 排列) : {t*1e3:8.3f} ms   ← 每次换密钥必付")
log(f"  dyn_ctx 命中 lru_cache             : {bench(lambda: T.dyn_ctx(tuple(rk)), 2000)*1e6:8.3f} us")
log(f"  _siv_keys (HMAC+2×SHA256)          : {bench(lambda: T._siv_keys(K0), 2000)*1e6:8.3f} us")
log(f"  derive() 旧 HKDF 路径               : {bench(lambda: T.derive(K0, NONCE), 2000)*1e6:8.3f} us")

# ------------------------------------------------------------ 2
log("")
log("### 2. 裸分组吞吐（rk/dc 已缓存，纯轮函数）")
dc = T.dyn_ctx(tuple(rk))
blk = RNG.getrandbits(128)
for mode, label in ((True, "默认（oblivious 恒时查表）"), (False, "回退 bytes.translate（非恒时）")):
    T.CT_TABLE_DEFAULT = mode
    t = bench(lambda: T.encrypt_block(blk, K0, rk=rk), 200)
    log(f"  encrypt_block {label:<34}: {t*1e3:8.3f} ms/blk  = {16/t/1024:8.2f} KiB/s")
T.CT_TABLE_DEFAULT = True
t = bench(lambda: T.decrypt_block(blk, K0, rk=rk), 200)
log(f"  decrypt_block {'默认':<34}: {t*1e3:8.3f} ms/blk  = {16/t/1024:8.2f} KiB/s")

log("")
log("### 3. S 层 / P 层 / 轮函数分项（单次调用）")
t = bench(lambda: T.sub_bytes(blk, r=8, dc=dc), 2000)
log(f"  S 层 sub_bytes（恒时查表）         : {t*1e6:8.2f} us")
T.CT_TABLE_DEFAULT = False
t = bench(lambda: T.sub_bytes(blk, r=8, dc=dc), 2000)
log(f"  S 层 sub_bytes（translate 回退）    : {t*1e6:8.2f} us")
T.CT_TABLE_DEFAULT = True
t = bench(lambda: T.sub_bytes_ct_scan(blk, r=8, dc=dc), 50)
log(f"  S 层 sub_bytes_ct_scan（纯 Python） : {t*1e6:8.2f} us")
t = bench(lambda: T.permute(blk, r=8, dc=dc), 500)
log(f"  P 层 permute（动态 PBox + 16×16 MDS）: {t*1e6:8.2f} us")
t = bench(lambda: T.permute(blk, r=8, dc=None), 500)
log(f"  P 层 permute（静态折叠，dc=None）   : {t*1e6:8.2f} us")
log(f"  ⇒ 单块 = 16×S + 16×P ≈ {16*(bench(lambda: T.sub_bytes(blk, r=8, dc=dc), 300)+bench(lambda: T.permute(blk, r=8, dc=dc), 300))*1e3:.3f} ms")

# ------------------------------------------------------------ 4
log("")
log("### 4. 三后端对比（同一批 32 块）")
batch = [RNG.getrandbits(128) for _ in range(32)]
t = bench(lambda: [T.encrypt_block(b, K0, rk=rk) for b in batch], 5)
log(f"  默认恒时查表   : {t*1e3:9.3f} ms/32blk = {32*16/t/1024:8.2f} KiB/s")
t = bench(lambda: T.encrypt_blocks_ct(batch, K0, rk=rk, dc=dc), 1, warm=0)
log(f"  bitsliced 32 路 : {t*1e3:9.3f} ms/32blk = {32*16/t/1024:8.2f} KiB/s")
t = bench(lambda: [T.encrypt_block_masked(b, K0, d=1, rng=random.Random(1), rk=rk, dc=dc) for b in batch[:4]], 1, warm=0)
log(f"  ISW d=1（4 块） : {t*1e3:9.3f} ms/4blk  = {4*16/t/1024:8.2f} KiB/s")

# ------------------------------------------------------------ 5
log("")
log("### 5. CTR 吞吐（裸 CTR，不含认证）")
for n in (16, 256, 4096, 65536):
    data = RNG.randbytes(n)
    reps = max(1, min(20, 262144 // n))
    t = bench(lambda: T.ctr_apply(K0, NONCE, data), reps)
    log(f"  {n:>6} B : {t*1e3:9.3f} ms  = {n/t/1024:9.2f} KiB/s")

log("")
log("### 6. SIV-AEAD seal / open 吞吐（含 HMAC 认证 + 每消息固定成本）")
rows = []
for n in (16, 64, 256, 1024, 4096, 16384, 65536):
    data = RNG.randbytes(n)
    reps = max(1, min(20, 131072 // n))
    ts = bench(lambda: T.seal(K0, NONCE, data), reps)
    s = T.seal(K0, NONCE, data)
    to = bench(lambda: T.open_(K0, NONCE, s), reps)
    rows.append((n, ts, to))
    log(f"  {n:>6} B : seal {ts*1e3:9.3f} ms ({n/ts/1024:8.2f} KiB/s) | open {to*1e3:9.3f} ms ({n/to/1024:8.2f} KiB/s)")

# 线性拟合：t = a + b*n
import numpy as np
ns = np.array([r[0] for r in rows], dtype=float)
for idx, name in ((1, "seal"), (2, "open")):
    ts = np.array([r[idx] for r in rows])
    A = np.vstack([np.ones_like(ns), ns]).T
    coef, *_ = np.linalg.lstsq(A, ts, rcond=None)
    log(f"  {name} 线性拟合: 固定成本 {coef[0]*1e3:.3f} ms + {coef[1]*1e6:.3f} us/B (渐近 {1/coef[1]/1024:.2f} KiB/s)")

log("")
log("### 7. 会话层 PersistentSession 摊销（每次 seal 换 nonce）")
try:
    import twill_session as S
    sess = S.Session(bytes.fromhex("0123456789ABCDEF" * 4))
    t = bench(lambda: sess.seal(b"x" * 64), 20)
    log(f"  Session.seal 64B（含 nonce 分配 + aad 绑定）: {t*1e3:9.3f} ms/条")
except Exception as e:
    log(f"  Session 测试跳过: {type(e).__name__}: {e}")

log("")
log("### 8. 掩码 / bitsliced 在 AEAD 里的代价")
t = bench(lambda: T.seal(K0, NONCE, b"x" * 256, ct=True), 2, warm=0)
log(f"  seal 256B ct=True (bitsliced) : {t*1e3:9.3f} ms")
t = bench(lambda: T.seal(K0, NONCE, b"x" * 256, masked=1, rng=random.Random(1)), 1, warm=0)
log(f"  seal 256B masked=1 (ISW d=1)  : {t*1e3:9.3f} ms")
t = bench(lambda: T.seal(K0, NONCE, b"x" * 256), 20)
log(f"  seal 256B 默认               : {t*1e3:9.3f} ms")

log("")
log("### 9. 与历史声明对照")
log("  v0.11.0 ReleaseNotes 声明 C 端 CTR 约 4.8~5.1 MiB/s；")
log("  v0.11.0 分析声明 Python 约 24→200 KiB/s（v8 等价优化后）。")
log("  本机实测 Python 默认恒时查表路径见上表第 5/6 节。")

log("")
log("=" * 92)
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t02_perf.txt"), "w").write("\n".join(OUT) + "\n")
