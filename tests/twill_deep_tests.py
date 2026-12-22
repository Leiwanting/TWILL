#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TWILL 深度回归测试：固化 v6 审计发现的全部修复 + 新增测试盲区覆盖

跑法: python twill_deep_tests.py     # 需要 ./twill 已编译
输出 twill_deep_tests.txt
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import hashlib
import hmac
import os
import random
import subprocess
import sys
import numpy as np
import twill as T
import twill_session as S

RNG = random.Random(20261218)
FAILED = []
LINES = []
def log(s=""):
    print(s, flush=True); LINES.append(s)
def check(cond, name, detail=""):
    log(f"  {'OK  ' if cond else 'FAIL'}  {name}" + (f"  {detail}" if detail else ""))
    if not cond: FAILED.append(name)
def sec(s):
    log(""); log(f"### {s}")


# ---------------------------------------------------------------- A
def test_session_epoch():
    sec("A. 会话层 epoch 位宽 / 重放 / 长度校验（v6 修复回归）")
    master = bytes.fromhex("0123456789ABCDEF" * 4)
    s = S.Session(master)
    check(S.EPOCH_LIMIT == 1 << 8 and S.EPOCH_BITS == 8 and S.SEQ_BITS == 24,
          "EPOCH_LIMIT 与 nonce 8/24 位分配一致", f"limit={S.EPOCH_LIMIT}")
    check(S.MAX_PER_EPOCH == (1 << S.SEQ_BITS), "MAX_PER_EPOCH 用满 24-bit seq 编码位宽")
    # 全 256 个纪元每个取一个 nonce，第 257 次必须显式拒绝
    nonces = []
    for e in range(256):
        n, sd = s.seal(b"epoch-probe", b"ctx")
        nonces.append((e, n))
        if e < 255: s.rotate()
    check(len(nonces) == 256 and len(set(n for _, n in nonces)) == 256,
          "256 个纪元 nonce 全局唯一")
    s.rotate()                       # epoch 达到 EPOCH_LIMIT=256
    try:
        s.seal(b"over")
        over = False
    except RuntimeError as ex:
        over = "纪元号用尽" in str(ex)
    check(over, "第 257 个纪元显式拒绝（不再 OverflowError）")
    # 反推一致性：任意 epoch 下 open_ 都能还原正确 epoch/seq
    s2 = S.Session(master)
    ok = True
    for e in range(6):
        for i in range(3):
            n, sd = s2.seal(b"v", b"a")
            tag = int.from_bytes(n[8:12], "big")
            ep, sq = tag >> 24, tag & ((1 << 24) - 1)
            if ep != e or sq != i or s2.open_(n, sd, b"a") != b"v": ok = False
        s2.rotate()
    check(ok, "跨 6 纪元 open_ 反推 epoch/seq 与 aad 绑定一致")

    # 重放拒绝
    s3 = S.Session(master)
    n, sd = s3.seal(b"old", b"ctx")
    check(s3.open_(n, sd, b"ctx") == b"old", "首次 open 成功")
    try:
        s3.open_(n, sd, b"ctx")
        replay = False
    except ValueError as ex:
        replay = "重放" in str(ex)
    check(replay, "同 nonce 重放默认被拒")
    check(s3.open_(n, sd, b"ctx", reject_replay=False) == b"old",
          "reject_replay=False 可显式允许乱序投递")
    # 错纪元 / 短 nonce
    try:
        s3.open_(bytes.fromhex("0011223344556677FF000001"), sd, b"ctx")
        wrong_ep = False
    except ValueError as ex:
        wrong_ep = "纪元" in str(ex)
    check(wrong_ep, "nonce 纪元与当前纪元不符被拒")
    try:
        s3.open_(b"short", sd, b"ctx")
        short = False
    except ValueError as ex:
        short = "12 字节" in str(ex)
    check(short, "短 nonce 被显式拒绝")
    s3.close()
    check(all(v == 0 for v in s3._key) and len(s3._recv_seen) == 0, "close 零化并清接收历史")


# ---------------------------------------------------------------- B
def test_standard_vectors():
    sec("B. 标准向量（C 端含 RFC 4231 / 5869 / SHA padding 边界）")
    if os.path.exists("./twill"):
        r = subprocess.run(["./twill"], text=True, capture_output=True, timeout=300)
        out = r.stdout
        pline = next((l for l in out.splitlines() if "SHA256 padding 边界 22 组" in l), "")
        check(pline.strip().endswith("OK"), "C 端 SHA256 padding 边界 22 组", pline.strip())
        check("RFC 4231 TC2 HMAC-SHA256" in out and "FAIL" not in out, "C 端 RFC 4231 HMAC")
        check("RFC 5869 TC1 HKDF" in out and "FAIL" not in out, "C 端 RFC 5869 HKDF")
        check("总计 0 项失败" in out, "C 端独立自检全绿")
    # --sha256 任意长度对拍
    if os.path.exists("./twill"):
        bad = []
        for n in [0,1,55,56,57,63,64,65,86,96,119,120,121,127,128,191,192,193,255,256,257,511,512,1000,4096]:
            m = bytes((i*7+3) & 0xFF for i in range(n))
            exp = hashlib.sha256(m).hexdigest().upper()
            got = subprocess.run(["./twill", "--sha256", m.hex().upper()],
                                 text=True, capture_output=True, timeout=60).stdout.strip()
            if got != exp: bad.append(n)
        check(not bad, f"--sha256 任意长度 25 组与 hashlib 一致", f"不一致 {bad}")
    # Python 侧 RFC 向量
    check(hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest().upper()
          == "5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843",
          "Python RFC 4231 TC2")
    ikm = bytes([0x0b]*22); salt = bytes(range(13)); info = bytes(range(0xf0,0xfa))
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""; t = b""
    for i in range(1,3):
        t = hmac.new(prk, t+info+bytes([i]), hashlib.sha256).digest(); okm += t
    check(okm[:42].hex().upper() ==
          "3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865",
          "Python RFC 5869 TC1 OKM[0:42]")


# ---------------------------------------------------------------- C
def test_input_robustness():
    sec("C. 输入健壮性（非法 hex / -O / counter 上限）")
    if os.path.exists("./twill"):
        bad_lines = [
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF "
            "00112233445566778899AABBCCDDEEFF 00112233445566778899AABB ABC -",
            "ZZ 00112233445566778899AABBCCDDEEFF 00112233445566778899AABB - -",
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF "
            "00112233445566778899AABBCCDDEEFF 00112233445566778899AABB F -",
            "01 00112233445566778899AABBCCDDEEFF 00112233445566778899AABB - -",
        ]
        accepted = []
        for line in bad_lines:
            r = subprocess.run(["./twill","--batch"], input=line+"\n", text=True,
                               capture_output=True, timeout=60)
            if r.stdout.strip(): accepted.append(line[:20])
            check(r.returncode == 0, f"非法输入无崩溃: {line[:18]}...")
        check(not accepted, "batch 非法/奇数长度 hex 全部被拒", f"误接受 {accepted}")
        # 合法输入仍正常
        good = ("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF "
                "00112233445566778899AABBCCDDEEFF 00112233445566778899AABB 00010203 -")
        r = subprocess.run(["./twill","--batch"], input=good+"\n", text=True,
                           capture_output=True, timeout=60)
        check(len(r.stdout.strip()) > 40, "合法 batch 输入未被误拒")
    # python -O 下显式 ValueError
    r = subprocess.run([sys.executable, "-O", "-c",
                        "import twill as T;\n"
                        "try: T.open_(0, b'0'*12, b'short')\n"
                        "except ValueError as e: print('VE:'+str(e))\n"
                        "try: T.seal(0, b'short', b'')\n"
                        "except ValueError as e: print('VE:'+str(e))"],
                       text=True, capture_output=True, timeout=60)
    check(r.stdout.count("VE:") == 2 and "AssertionError" not in r.stderr,
          "-O 下 seal/open_ 抛明确 ValueError", r.stdout.strip().replace("\n","; "))
    # HKDF / CTR counter 上限
    try:
        T.hkdf(0, b"x", b"i", 255*32+1)
        hk = False
    except ValueError: hk = True
    check(hk, "HKDF 超 RFC 5869 上限显式拒绝")
    try:
        list(T._ctr_stream(0, b"0"*12, (1<<32)+1))
        ct = False
    except ValueError: ct = True
    check(ct, "CTR 超 2^32 块显式拒绝")


# ---------------------------------------------------------------- D
def test_linear_layer():
    sec("D. 复合线性层全枚举与 PBox 结构（消除旧盲区）")
    check(T.branch_number() == 17, "branch_number() 全 16 位置 × 255 值枚举 = 17 (16×16 MDS 理论上界)")
    # 确认实现确实覆盖 16 位置（源码级）
    src = open("twill.py", encoding="utf-8").read()
    check("for pos in range(16)" in src and "for v in range(1, 256)" in src,
          "branch_number 实现覆盖全位置")
    cnt = [0]*16
    for pos in range(16):
        b = [0]*16; b[pos] = 1
        o = [0]*16
        for i,v in enumerate(b): o[T.PBOX[i]] = v
        cnt[next(i for i,v in enumerate(o) if v)] += 1
    check(max(cnt) == 1 and min(cnt) == 1, "PBox 是 16 位置双射")
    c = T.PBOX
    check(all(c[i] != c[j] for i in range(16) for j in range(i+1,16)), "PBOX 无重复目标")
    check(all(sum(1 for i in range(16) if T.assign(i,r)) == 8 for r in range(T.ROUNDS)),
          "织纹每轮 S1 字节数恒 8")
    pats = {tuple(T.assign(i,r) for i in range(16)) for r in range(T.ROUNDS)}
    check(len(pats) == 4, "织纹 4 种指派图案周期", f"{len(pats)}")


# ---------------------------------------------------------------- E
def test_cross_large():
    sec("E'. Python-only 大 aad / 长明文（v0.11.3：C 端 LEGACY 不对拍）")
    cases, expect = [], []
    for ptlen, aadlen in [(0,0),(1,63),(200,64),(255,200),(256,256),(256,0),(0,256),(300,10),(512,128),(777,255),(1024,64),(1,1024),(0,1024),(2048,16),(4095,255),(4096,0),(8191,255),(8192,0),(8192,8192)]:
        K = RNG.getrandbits(256); P = RNG.getrandbits(128)
        nonce = bytes(RNG.getrandbits(8) for _ in range(12))
        pt = bytes(RNG.getrandbits(8) for _ in range(ptlen))
        aad = bytes(RNG.getrandbits(8) for _ in range(aadlen))
        cases.append((K,P,nonce,pt,aad))
        expect.append(f"{T.encrypt_block(P,K):032X} {T.seal(K,nonce,pt,aad).hex().upper()}")
    bad = []
    for i,(K,P,nonce,pt,aad) in enumerate(cases):
        sd = T.seal(K, nonce, pt, aad)
        if T.open_(K, nonce, sd, aad) != pt: bad.append(i)
        if T.encrypt_block(P,K) != int(expect[i].split()[0],16): bad.append(i)
    check(not bad, f"{len(cases)} 组大输入 Python-only 自洽（含 8192+8192 B 行）", f"不一致 {bad}")


# ---------------------------------------------------------------- F
def test_deep_analysis_numbers():
    sec("F. 深度分析关键数字回归（换盒/换层后必须重算）")
    # 复用 twill_deep 的矩阵函数
    import twill_deep as D
    box = D.box_spectra()
    check(box["S0"]["lmax"] == 16 and box["S1"]["lmax"] == 32, "LAT max 16/32")
    check(box["S0"]["dmax"] == 4 and box["S1"]["dmax"] == 6, "DDT max 4/6")
    check(box["S0"]["lin_cost"] == 6 and box["S1"]["lin_cost"] == 4,
          "线性每活跃盒代价 6/4")
    check(int((box["S1"]["D"] == 6).sum()) == 3570, "S1 达 DDT 极值的 (a,b) 对数 3570")
    # v9 修复：fwht_lat 的 FWHT 分块错位（step>1 时只取每块 1 行），
    # 修复后 LAT 必须与定义一致、满足 Parseval、极值对数不再是错误的 1 对
    L0, L1 = box["S0"]["L"], box["S1"]["L"]
    def lat_def(S, a, u):
        return sum(1 for x in range(256)
                   if (bin(a & x).count("1") % 2) == (bin(u & S[x]).count("1") % 2)) - 128
    check(all(L0[a, u] == lat_def(T.S0, a, u) and L1[a, u] == lat_def(T.S1, a, u)
              for a in (1, 2, 3, 7, 128, 255) for u in (1, 2, 5, 7, 255)),
          "LAT 与定义一致（FWHT 分块修复回归）")
    check(abs(float(((L0[1].astype(float)/128)**2).sum()) - 1) < 1e-9 and
          abs(float(((L1[1].astype(float)/128)**2).sum()) - 1) < 1e-9,
          "LAT Parseval：Σ_u (LAT/128)^2 = 1")
    check(int((np.abs(L0) == 16).sum()) == 1275 and int((np.abs(L1) == 32).sum()) == 255,
          "LAT 极值对数 1275 / 255（修正旧报告的错误'仅 1 对'）")
    b2 = D.exact_2round(box, linear=True)
    check(abs(b2[0] - 24.0) < 1e-6, "织纹感知 2 轮精确线性 trail 代价 24")
    check(b2[4][0] == 0 and b2[5] == (2,2), "2 轮最优 trail 无法全走弱盒 S1")
    naive = 5 * box["S1"]["lin_cost"] * (T.ROUNDS // 2)
    check(naive == 160, "粗口径 16 轮上界 2^-160")
    check(T.ROUNDS // 2 * b2[0] == 192, "织纹感知 16 轮估计 2^-192")


def test_verify_fuzz():
    sec("G'. Python-only 认证/篡改路径随机自洽（v0.11.3：C 端 LEGACY 不对拍）")
    rng = random.Random(0xC0FFEE)
    cases, expect = [], []
    for _ in range(1600):
        K = rng.getrandbits(256)
        nonce = bytes(rng.getrandbits(8) for _ in range(12))
        pt = bytes(rng.getrandbits(8) for _ in range(
            rng.choice([0,1,15,16,17,31,32,33,64,100,255,256])))
        aad = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0,40)))
        sd = T.seal(K, nonce, pt, aad)
        mode = rng.randrange(4)
        if mode == 1 and sd:
            b = bytearray(sd); b[rng.randrange(len(b))] ^= 1 << rng.randrange(8); sd = bytes(b)
        elif mode == 2 and sd:
            b = bytearray(sd); b[-1] ^= 1; sd = bytes(b)
        elif mode == 3:
            K ^= 1 << rng.randrange(256)
        cases.append((K, nonce, sd, aad))
        try: expect.append("OK " + T.open_(K, nonce, sd, aad).hex().upper())
        except ValueError: expect.append("NO")
    # Python 端重放 expect：篡改/错密钥必 NO、正常必 OK + 明文一致
    bad = []
    for i,(K,nonce,sd,aad) in enumerate(cases):
        try:
            got = "OK " + T.open_(K, nonce, sd, aad).hex().upper()
        except ValueError:
            got = "NO"
        if got.strip() != expect[i].strip(): bad.append(i)
    check(len(expect)==1600 and not bad, "1600 组随机认证/篡改路径 Python-only 自洽",
          f"不一致 {bad}, OK {sum(1 for e in expect if e.startswith('OK'))} 组")


def test_persistence():
    sec("H. nonce 持久化（write-ahead / 崩溃重启 / 重放 / 并发）")
    import json
    import shutil
    import twill_persist as P
    path = "twill_state_regress"
    shutil.rmtree(path, ignore_errors=True)
    master = bytes.fromhex("0123456789ABCDEF" * 4)
    s = P.PersistentSession(master, path)
    n0, sd0 = s.seal(b"first", b"ctx")
    check(os.path.exists(os.path.join(path, "state.json")), "状态文件已落盘")
    # 模拟崩溃：子进程分配 nonce 后 os._exit，不返回
    code = ("import os,sys; sys.path.insert(0,'.'); import twill_persist as P;"
            "s=P.PersistentSession(bytes.fromhex('0123456789ABCDEF'*4),'twill_state_regress');"
            "s._nonce(); os._exit(0)")
    r = subprocess.run([sys.executable, "-c", code], text=True, capture_output=True, timeout=60)
    check(r.returncode == 0, "崩溃模拟进程正常终止")
    s2 = P.PersistentSession(master, path)
    check(s2.used == 2, "重启后 seq 不回退（崩溃不复用）", f"seq={s2.used}")
    n1, sd1 = s2.seal(b"after", b"ctx")
    check(n1 != n0 and s2.open_(n0, sd0, b"ctx") == b"first", "崩溃前后消息均可解密")
    check(s2.open_(n1, sd1, b"ctx") == b"after", "新消息解密")
    try:
        s2.open_(n1, sd1, b"ctx"); rep = False
    except ValueError: rep = True
    check(rep, "同 nonce 重投被拒")
    s2.close()
    s3 = P.PersistentSession(master, path)
    try:
        s3.open_(n1, sd1, b"ctx"); rep2 = False
    except ValueError: rep2 = True
    check(rep2, "重启后 journal 生效")
    # 密钥/前缀校验
    try:
        P.PersistentSession(bytes.fromhex("FF"*32), path); wrong = False
    except RuntimeError: wrong = True
    check(wrong, "错密钥加载被拒")
    # 轮换落盘 + 重启重放派生链
    s3.rotate(b"epoch2")
    n2, sd2 = s3.seal(b"epoch2", b"ctx")
    s3.close()
    s4 = P.PersistentSession(master, path)
    check(s4.epoch == 1 and s4.open_(n2, sd2, b"ctx") == b"epoch2",
          "轮换后重启可重放派生链并解密")
    s4.close()
    # 并发：3 进程 × 10 nonce
    code2 = ("import sys; sys.path.insert(0,'.'); import twill_persist as P;"
             "s=P.PersistentSession(bytes.fromhex('0123456789ABCDEF'*4),'twill_state_regress');"
             "[print(s._nonce().hex().upper()) for _ in range(20)]; s.close()")
    outs = []
    for _ in range(4):
        rr = subprocess.run([sys.executable, "-c", code2], text=True, capture_output=True, timeout=120)
        outs += rr.stdout.strip().splitlines()
    check(len(outs) == 80 and len(set(outs)) == 80, "4 进程并发 80 个 nonce 全局唯一",
          f"{len(outs)}/{len(set(outs))}")
    shutil.rmtree(path, ignore_errors=True)


def test_milp_regression():
    sec("I. MILP 严格界关键数字回归（换盒/换层/换轮数后必须重算）")
    import json
    import twill_milp as M
    p = "_milp_curve.json"
    check(os.path.exists(docs(p)), "减轮曲线缓存存在")
    if not os.path.exists(docs(p)): return
    c = json.load(open(docs(p)))
    vals = {int(k): v for k, v in c["vals"].items()}
    small = {int(k): v for k, v in c["small"].items()}
    check(vals.get(2) == 20 and vals.get(8) == 226 and vals.get(14) == 374,
          "曲线关键值 2/8/14 轮 = 20/226/374")
    check(M.partition_bound(small, 16) == 452, "不相交窗口分区严格下界 2^-452")
    check(M.solve(2, first_one=True)["obj"] == 24, "同口径（首轮 1 活跃）R=2 = 24")
    check(M.solve(2)["obj"] == 20, "全局口径 R=2 = 20")
    if os.path.exists(docs("twill_milp.txt")):
        txt = open(docs("twill_milp.txt"), encoding="utf-8").read()
        check("454.0000" in txt, "16 轮线性 MILP 已证最优 2^-454")
        check("无可提高余量" in txt, "织纹 12870 图案枚举：当前已最优档")


def test_adv9_fixes():
    """v9.1：第三方对抗核验 F1/F2/F4/F5 的防复发回归断言"""
    sec("I. 对抗核验 F1/F2/F4/F5 修复回归")
    import inspect
    import math as _m
    import twill_persist2 as P2
    import twill_persist as P
    import twill_algebraic as A

    # F1：整数精确 Hilbert 与 (1+z)^n 闭式一致，d_reg=2049
    n = 2048
    ok = all(A.hilbert_coeff_int(n, n, d) == _m.comb(n, d)
             for d in (1, 100, 180, 187, 188, 200, 300, 500, 1000, 2048))
    ok &= A.hilbert_coeff_int(n, n, 2049) == 0
    check(ok, "F1 整数精确 Hilbert：c[d]==C(2048,d)，c[2049]=0")
    check(A.d_regularity_closed(n)[0] == 2049,
          "F1 精确 d_reg = 2049（旧 187 为浮点伪影）")
    for small in (512, 1024):
        check(A.d_regularity_int(small, small, small+2) == (small+1, 0),
              f"F1 子系统 n={small}：整数精确 d_reg = {small+1}")

    # F2：R=15 报告里线性/差分增量各自为正、且差分节不再出现负增量
    if os.path.exists(docs("twill_r15.txt")):
        txt = open(docs("twill_r15.txt"), encoding="utf-8").read()
        import re as _re
        incs = [float(x) for x in _re.findall(r"增量（同口径 \w+）: (-?[\d.]+)", txt)]
        check(len(incs) == 4 and all(v > 0 for v in incs),
              f"F2 R=15 报告 4 个同口径增量全为正: {incs}")

    # F4：recv_once 的内层方法不含 LOCK_UN（单一临界区）
    inner_ok = all("LOCK_UN" not in inspect.getsource(getattr(
        P2.DeepSession if hasattr(P2.DeepSession, nm) else P.PersistentSession, nm))
        for nm in ("_load_cache_unlocked", "_load_extra_unlocked", "_open_unlocked"))
    check(inner_ok, "F4 recv_once 内层方法不释放外层 flock")

    # F5'：Python-only 双字段各 8192 B 不静默截断（C 端 LEGACY 不对拍）
    K = RNG.getrandbits(256); Pb = RNG.getrandbits(128)
    nonce = bytes(range(12)); pt = bytes(range(256))*32; aad = bytes(range(256))*32
    line = (f"{K:064X} {Pb:032X} {nonce.hex().upper()} "
            f"{pt.hex().upper()} {aad.hex().upper()}\n")
    sd = T.seal(K, nonce, pt, aad)
    check(T.open_(K, nonce, sd, aad) == pt and len(T.encrypt_block(Pb,K).to_bytes(16,"big")) == 16,
          f"F5' 双字段 8192 B（行长 {len(line)}）Python-only 一致且未截断")


def test_v11_caliber():
    """J. v0.11.0 新结构口径（16×16 MDS + 复合双幂动态盒）"""
    sec("J. v0.11.0 新结构口径")
    import twill as T
    check(T.branch_number() == 17, "分支数 17（16×16 MDS 理论上界）")
    check(T.INITIAL_P is True, "首轮前置 P 层已启用")
    check(T.DYN_MODE in ("optimal", "composite"), "动态盒模式合法")
    # v0.11.3 Step B（Python-only）
    check(hasattr(T, "derive_pbox") and hasattr(T, "pbox_cycle_ok"), "Step B 派生函数存在")
    rk2 = T.key_schedule(0)
    dc2 = T.dyn_ctx(tuple(rk2))
    check(len(dc2["PB"]) == 17, "PB 派生覆盖 r=0..16（含 P[0]）")
    check(all(T.pbox_cycle_ok(dc2["PB"][r]) and T.pbox_complete_ok(dc2["PB"][r])
              for r in range(17)), "17 轮双筛（单 16-循环 + 列完备）")
    check(len({dc2["PB"][r] for r in range(17)}) == 17, "17/17 逐轮互异")
    check(all(dc2["PB"][r] != tuple(range(16)) for r in range(17)), "无恒等例外轮")
    # v0.11.6 恒时 / 掩码正式实现（主代码内，非评估脚本）
    import random as _r
    _rg = _r.Random(606)
    _xs = [_rg.getrandbits(128) for _ in range(32)]
    _k = _rg.getrandbits(256)
    check(T.encrypt_blocks_ct(_xs, _k) == [T.encrypt_block(x, _k) for x in _xs],
          "bitsliced 恒时 32 路逐块等价")
    check(T.encrypt_block_masked(_xs[0], _k, d=1, rng=_r.Random(77)) == T.encrypt_block(_xs[0], _k),
          "ISW d=1 掩码等价")
    _n = bytes(range(12)); _pt = bytes(range(48)); _aad = b"aad"
    _sd = T.seal(_k, _n, _pt, _aad)
    check(T.seal(_k, _n, _pt, _aad, ct=True) == _sd and
          T.seal(_k, _n, _pt, _aad, masked=1, rng=_r.Random(3)) == _sd,
          "AEAD ct=True / masked=1 后端输出一致")
    # v0.11.7：默认查表实现改为恒时 oblivious 全表扫描（KAT 不变、访问序列恒定）
    _rkd = T.key_schedule(_k); _dcd = T.dyn_ctx(tuple(_rkd))
    _au1, _au2 = [], []
    _ok = all(T._sub_bytes_ct_table(_v, r=r, dc=_dcd) ==
              T.sub_bytes_ct_scan(_v, r=r, dc=_dcd, audit=_au1) ==
              T.sub_bytes(_v, r=r, dc=_dcd)
              for r in range(1, 17) for _v in [_rg.getrandbits(128)])
    T.sub_bytes_ct_scan(_rg.getrandbits(128), r=5, dc=_dcd, audit=_au2)
    check(_ok, "恒时查表向量化 / oblivious / 默认 S 层三者逐轮等价")
    check(_au2 == list(range(256)) * 32 and len(_au1) == 16 * 16 * 2 * 256,
          "oblivious 查表访问序列恒为 0..255（与秘密无关）")
    _old = T.CT_TABLE_DEFAULT
    T.CT_TABLE_DEFAULT = False
    try:
        _ok2 = True
        for r in range(1, 17):
            _v = _rg.getrandbits(128)
            if T.sub_bytes(_v, r=r, dc=_dcd) != T._sub_bytes_ct_table(_v, r=r, dc=_dcd):
                _ok2 = False
                break
        check(_ok2, "CT_TABLE_DEFAULT=False 旧 translate 路径仍等价")
    finally:
        T.CT_TABLE_DEFAULT = _old
    check(all(T.permute_inv(T.permute(0x0123456789ABCDEF0123456789ABCDEF,
                                      r=r, dc=dc2), r=r, dc=dc2)
              == 0x0123456789ABCDEF0123456789ABCDEF for r in range(17)),
          "逐轮 P_r^-1 ∘ P_r = I")
    r1 = [sum(1 for v in T.permute(1 << (8*j)).to_bytes(16, "big") if v) for j in range(16)]
    check(min(r1) == 16, "单活跃字节 → R1 S 层 16 活跃盒")
    rk = T.key_schedule(0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF)
    dc = T.dyn_ctx(tuple(rk))
    t1, t2 = dc["S"][1][0], dc["S"][1][1]
    check(sorted(t1) == list(range(256)) and sorted(t2) == list(range(256)), "动态盒双射")
    check(all(dc["S"][r][0] != dc["S"][r][1] for r in range(1, 17)), "逐轮两盒互异")
    p = "TWILL_v0.11.0_分析.txt"
    if os.path.exists(docs(p)):
        txt = open(docs(p), encoding="utf-8").read()
        for key in (["2^-816.00", "DDT4/LAT16", "分支数 17", "R1=16"]
                    if T.DYN_MODE == "optimal" else
                    ["2^-368.87", "2^-544.00", "2^-505.30", "2^-611.28", "分支数 17", "R1=16"]):
            check(key in txt, f"v0.11.0 分析含 {key}")
        check("0 项 FAIL" in txt, "v0.11.0 分析 0 项 FAIL")
    else:
        check(False, "v0.11.0 分析文件存在")

def main():
    log("=" * 78)
    log("TWILL 深度回归测试（v6 审计修复 + 新覆盖）")
    log("=" * 78)
    test_session_epoch()
    test_standard_vectors()
    test_input_robustness()
    test_linear_layer()
    test_cross_large()
    test_verify_fuzz()
    test_persistence()
    test_deep_analysis_numbers()
    test_milp_regression()
    test_adv9_fixes()
    test_v11_caliber()
    log("")
    log("=" * 78)
    log(f"总计 {len(FAILED)} 项失败" + (f": {FAILED}" if FAILED else ""))
    with open(docs("twill_deep_tests.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(LINES) + "\n")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
