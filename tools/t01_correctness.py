#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T01 正确性 / 往返 / AEAD 契约 / 篡改矩阵 / 域分离 / nonce 语义"""
import sys, os, random, hashlib, hmac, time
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

RNG = random.Random(20261222)
K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF

log("=" * 88)
log("TWILL v0.13.0.0 · T01 正确性与 AEAD 契约测试")
log("=" * 88)

# ---------------------------------------------------------------- 1
sec("1. 固化 KAT 重放（twill_kat.txt 权威）")
# v0.13.0.0：KAT 已重固化（P1 拉丁方随机化 + P3 后置换 R_r + P4 prk 解耦）
# 向量取自重新生成的 docs/twill_kat.txt
VEC = [
    (0, 0, "16C3D940AB8804779C9BAD77AEB1EAB8"),
    (0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF,
     0x00112233445566778899AABBCCDDEEFF, "CCD74C8A13B1907279550A98EC48631C"),
    ((1 << 256) - 1, (1 << 128) - 1, "AAFC9E1309472F3065F69E8DC205A0CD"),
    (0xCAFEBABEDEADBEEF0123456789ABCDEFCAFEBABEDEADBEEF0123456789ABCDEF,
     0x13579BDF2468ACE013579BDF2468ACE0, "335BF14EBD9963BD1B0BA566D6AF98D9"),
]
# v0.12.0.0：确认 twill_kat.txt 与运行时一致，防止文件与实现漂移
_katf = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "twill_kat.txt")
if os.path.exists(_katf):
    _k = open(_katf, encoding="utf-8").read()
    _miss = [c for _, _, c in VEC if c not in _k]
    check(not _miss, "twill_kat.txt 含全部固化向量", f"缺失 {len(_miss)} 组")
for k, p, c in VEC:
    got = f"{T.encrypt_block(p, k):032X}"
    check(got == c, f"分组 KAT K={k:016X}..", f"got={got}")
    check(f"{T.decrypt_block(int(c,16), k):032X}" == f"{p:032X}", f"分组逆 KAT K={k:016X}..")

nonce = bytes.fromhex("00112233445566778899AABB")
ks = b"".join(T._ctr_stream(K0, nonce, 2))
check(ks.hex().upper() == "878D4B919D5C9C8DD9383E06A676F1B4020975D8D5952E41EC1F01E868015DE6",
      "CTR keystream KAT")
pt32 = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
check(T.ctr_apply(K0, nonce, pt32).hex().upper() ==
      "878C499299599A8AD131340DAA7BFFBB121867CBC1803856F4061BF3741C43F9", "CTR apply KAT")
aad = b"TWILL-128-aad"
sealed = T.seal(K0, nonce, pt32, aad)
check(sealed.hex().upper() ==
      "765E568473A63C174EAD249AFA3329D5A60E35EA13CDE48BB694C7208395BD7E5299B8BCE7BF023674FDA1C3235BEF5F",
      "AEAD sealed KAT")
check(T.open_(K0, nonce, sealed, aad) == pt32, "AEAD open KAT")

# ---------------------------------------------------------------- 2
sec("2. 裸分组往返 + 三条后端等价（默认恒时查表 / bitsliced / ISW d=1,d=2）")
bad = 0
for _ in range(300):
    p, k = RNG.getrandbits(128), RNG.getrandbits(256)
    if T.decrypt_block(T.encrypt_block(p, k), k) != p:
        bad += 1
check(bad == 0, "随机 300 组加解密往返", f"不一致={bad}")

rk = T.key_schedule(K0); dc = T.dyn_ctx(tuple(rk))
blk = [RNG.getrandbits(128) for _ in range(8)]
ref = [T.encrypt_block(b, K0, rk=rk) for b in blk]
bs = T.encrypt_blocks_ct(blk, K0, rk=rk, dc=dc)
check(bs == ref, "bitsliced 8 路逐块等价")
bad = 0
for b, r in zip(blk, ref):
    if T.encrypt_block_masked(b, K0, d=1, rng=random.Random(5), rk=rk, dc=dc) != r: bad += 1
    if T.encrypt_block_masked(b, K0, d=2, rng=random.Random(6), rk=rk, dc=dc) != r: bad += 1
check(bad == 0, "ISW d=1 / d=2 掩码逐块等价", f"不一致={bad}")
check(T.encrypt_block_masked(blk[0], K0, d=1, rk=rk, dc=dc) == ref[0], "ISW 用 CSPRNG 默认 rng 等价")

# 减轮往返
bad = 0
for R in (1, 2, 3, 5, 8, 16):
    k = RNG.getrandbits(256); p = RNG.getrandbits(128)
    c = T.encrypt_rounds(p, k, R)
    rkR = T.key_schedule(k, rounds=R); dcR = T.dyn_ctx(tuple(rkR))
    st = c ^ rkR[R]
    st = T.sub_bytes(st, inv=True, r=R, dc=dcR)
    for r in range(R - 1, 0, -1):
        st ^= rkR[r]
        st = T.permute_inv(st, r=r, dc=dcR)
        st = T.sub_bytes(st, inv=True, r=r, dc=dcR)
    st = T.permute_inv(st, r=0, dc=dcR) ^ rkR[0]
    if st != p: bad += 1
check(bad == 0, "减轮 R=1/2/3/5/8/16 往返一致", f"不一致={bad}")

# ---------------------------------------------------------------- 3
sec("3. AEAD 长度边界往返")
bad = []
for n in (0, 1, 15, 16, 17, 31, 32, 33, 255, 256, 257, 1023, 1024, 4095, 4096, 8191, 8192):
    p = RNG.randbytes(n); a = RNG.randbytes(RNG.randrange(0, 40))
    s = T.seal(K0, nonce, p, a)
    if len(s) != n + T.TAG_LEN: bad.append((n, "len"))
    if T.open_(K0, nonce, s, a) != p: bad.append((n, "rt"))
check(not bad, "长度 0/1/15/16/17/31/32/33/…/8191/8192 往返", f"异常={bad}")

# ---------------------------------------------------------------- 4
sec("4. 篡改矩阵：逐字节逐比特翻转必须 100% 拒绝且错误信息统一")
msgs = set()
rej = 0; tot = 0
for n in (0, 16, 48):
    p = RNG.randbytes(n); a = b"AAD"
    s = T.seal(K0, nonce, p, a)
    for i in range(len(s)):
        for bit in (0, 3, 7):
            b = bytearray(s); b[i] ^= (1 << bit); tot += 1
            try:
                T.open_(K0, nonce, bytes(b), a); msgs.add("ACCEPT!")
            except ValueError as e:
                rej += 1; msgs.add(str(e))
check(rej == tot, f"密文+tag 逐字节逐比特篡改全拒", f"{rej}/{tot}")
check(len(msgs) == 1, "认证失败错误信息唯一（无区分泄漏）", f"{msgs}")
for dname, mut in (("aad 追加 1 字节", lambda a: a + b"\x00"),
                   ("aad 删 1 字节", lambda a: a[:-1]),
                   ("aad 交换", lambda a: bytes(reversed(a)))):
    ok = False
    try:
        T.open_(K0, nonce, sealed, mut(aad)); ok = True
    except ValueError:
        pass
    check(not ok, f"{dname} 被拒绝")
try:
    T.open_(K0, nonce, sealed[:-1], aad); ok = True
except ValueError as e:
    ok = str(e)
check(ok != True, "sealed 长度 < TAG_LEN 被拒绝", f"{ok}")

# ---------------------------------------------------------------- 5
sec("5. 域分离 / 绑定性")
check(T.seal(K0, nonce, pt32, b"") != T.seal(K0, nonce, pt32, b"\x00"), "aad='' 与 aad='\\x00' 域分离")
# (nonce,aad,pt) 拼接歧义
n2 = bytes.fromhex("AABBCCDDEEFF001122334455")
x = T.seal(K0, nonce, b"AB", b"CD")
y = T.seal(K0, nonce, b"CD", b"AB")
check(x != y, "aad/pt 交换不产生同 tag")
# 长度前缀：不同切分不得同 tag
import twill as _T
e1 = _T._siv_msg(nonce, b"AA", b"BB")
e2 = _T._siv_msg(nonce, b"A", b"ABB")
check(e1 != e2, "长度前缀消除 (aad,pt) 切分歧义")
check(T.seal(K0, nonce, pt32) != T.seal(K0 ^ 1, nonce, pt32), "密钥单比特翻转改变 sealed")
check(T.seal(K0, nonce, pt32) != T.seal(K0, bytes.fromhex("00112233445566778899AABC"), pt32),
      "nonce 单比特翻转改变 sealed")

# ---------------------------------------------------------------- 6
sec("6. nonce 语义（SIV 误用抵抗）")
a1 = T.seal(K0, nonce, b"AAAA", b"")
a2 = T.seal(K0, nonce, b"AAAA", b"")
check(a1 == a2, "同 nonce 同明文幂等")
b1 = T.seal(K0, nonce, b"AAAA", b"")
b2 = T.seal(K0, nonce, b"BBBB", b"")
xor_ct = bytes(x ^ y for x, y in zip(b1[:-16], b2[:-16]))
xor_pt = bytes(x ^ y for x, y in zip(b"AAAA", b"BBBB"))
check(xor_ct != xor_pt, "同 nonce 不同明文：ct1^ct2 ≠ p1^p2（SIV 合成 IV 生效）",
      f"ct_xor={xor_ct.hex()} pt_xor={xor_pt.hex()}")
check(b1[-16:] != b2[-16:], "同 nonce 不同明文：tag 不同")
# 旧 CTR 路径对照
c1 = T.ctr_apply(K0, nonce, b"AAAA"); c2 = T.ctr_apply(K0, nonce, b"BBBB")
check(bytes(x ^ y for x, y in zip(c1, c2)) == xor_pt, "对照：裸 CTR nonce 重用直接泄露 p1^p2")

# ---------------------------------------------------------------- 7
sec("7. 非法输入拒绝")
bad = []
for badnonce in (b"", b"\x00" * 11, b"\x00" * 13):
    try:
        T.seal(K0, badnonce, b"x"); bad.append(len(badnonce))
    except ValueError:
        pass
check(not bad, "nonce 长度 ≠ 12 全部拒绝", f"放行={bad}")
try:
    next(iter(T._ctr_stream(K0, nonce, (1 << 32) + 1))); ok = True
except ValueError as e:
    ok = False
check(not ok, "CTR 块数 > 2^32 被拒绝（不回绕）")
try:
    next(iter(T._siv_stream(K0, b"\xff" * 16, 2))); ok = True
except ValueError:
    ok = False
check(not ok, "SIV 计数器 128-bit 上溢被拒绝")
# seal/open 层面的大消息闸门
try:
    T.seal(K0, nonce, b"")  # 正常
    import twill as _t
    _old = _t.SIV_MAX_BLOCKS
    _t.SIV_MAX_BLOCKS = 1
    try:
        _t.seal(K0, nonce, b"x" * 32); ok = True
    except ValueError:
        ok = False
    _t.SIV_MAX_BLOCKS = _old
    check(not ok, "seal 层 SIV_MAX_BLOCKS 闸门生效")
except Exception as e:
    check(False, "seal 层闸门测试异常", str(e))

# ---------------------------------------------------------------- 8
sec("8. 动态层结构不变量（17 轮派生排列 / 动态盒）")
badc = 0; badk = 0; dup = 0; ident = 0; samepos = 0
for _ in range(6):
    k = RNG.getrandbits(256); rkk = T.key_schedule(k); d = T.dyn_ctx(tuple(rkk))
    pbs = [d["PB"][r] for r in range(0, 17)]
    for r, pb in enumerate(pbs):
        if not T.pbox_cycle_ok(pb): badc += 1
        if not T.pbox_complete_ok(pb): badk += 1
        if pb == tuple(range(16)): ident += 1
    if len(set(pbs)) != len(pbs): dup += 1
    for r in range(1, 17):
        if pbs[r] == T.PBOX: samepos += 1
check(badc == 0, "6 密钥 × 17 轮派生排列全部单 16-循环", f"违规={badc}")
check(badk == 0, "6 密钥 × 17 轮派生排列全部列完备", f"违规={badk}")
check(dup == 0, "每密钥 17 轮排列互异", f"重复密钥={dup}")
check(ident == 0, "无恒等排列", f"命中={ident}")
check(samepos == 0, "派生排列不等于静态 PBOX", f"命中={samepos}")
nb = 0; nt = 0
for _ in range(3):
    k = RNG.getrandbits(256); rkk = T.key_schedule(k); d = T.dyn_ctx(tuple(rkk))
    for r in range(1, 17):
        for t in (0, 1):
            tab = d["S"][r][t]
            if sorted(tab) != list(range(256)): nb += 1
        if d["S"][r][0] == d["S"][r][1]: nt += 1
check(nb == 0, "3 密钥 × 16 轮 × 2 盒 = 96 张动态盒全部双射", f"非双射={nb}")
check(nt == 0, "同轮两盒互异", f"相同={nt}")

log("")
log("-" * 88)
log(f"T01 结论：{'全部通过' if not FAILED else '存在失败项 ' + str(FAILED)}")
log("-" * 88)
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t01_correctness.txt"), "w").write("\n".join(OUT) + "\n")
sys.exit(1 if FAILED else 0)
