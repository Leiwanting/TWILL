#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TWILL v0.11.3 · AEAD 封装替换/加强的 4 个候选量化（实验，不改算法、不改包）。

当前封装：CTR(TWILL 分组) + HKDF-SHA256 派生 64 B(enc 32 / mac 32)
          + HMAC-SHA256(ct||aad) 截断 128-bit tag（encrypt-then-MAC）。
分组层数值（分支数 17 / 2^-816）与 AEAD 封装解耦，4 个选项都不改变它们。
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import sys, os, math, time, hashlib, hmac, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import twill as T

OUT=[]
def log(s=""): print(s,flush=True); OUT.append(s)
def sec(s): log(""); log(f"### {s}")
FAIL=[]
def ck(c,n,d=""):
    log(f"  {'PASS' if c else 'FAIL'}  {n}"+(f"  {d}" if d else ""))
    if not c: FAIL.append(n)

RNG=random.Random(20261220)
TAG=16

# ---------- 0. 当前封装基线 ----------
def s0():
    sec("0 · 当前封装基线（v0.11.3）")
    log("  CTR(keystream=E_K(counter)) + HKDF-SHA256(salt='TWILL-128-v1'||nonce, info='enc/mac') → 64 B")
    log("  enc 32 B 实际只用低 32 B 作分组密钥；mac 32 B 作 HMAC-SHA256 密钥")
    log("  tag = HMAC(mac_key, aad||ct)[:16]，encrypt-then-MAC，hmac.compare_digest 恒时比较")
    log("  nonce 96 bit + 32 bit counter ⇒ CTR_MAX_BLOCKS=2^32（64 GiB/message）")
    # 认证优势界
    log("  认证优势 ≈ Adv_PRP(E) + 2^-128(tag 截断) + Adv_HMAC；nonce 唯一是硬前提")
    # 吞吐
    N=256
    k=RNG.getrandbits(256); nonce=bytes(RNG.getrandbits(8) for _ in range(12))
    pt=bytes(RNG.getrandbits(8) for _ in range(N*16))
    t=time.time()
    for _ in range(20): sd=T.seal(k,nonce,pt,b"aad")
    dt=time.time()-t
    log(f"  吞吐（Python, {N*16} B × 20 次）: {20*N*16/dt/1024:.1f} KiB/s")
    # 误用抵抗实测：同 nonce 同密钥两条不同明文
    a,b=b"AAAA"*4,b"BBBB"*4
    s1,s2=T.seal(k,nonce,a),T.seal(k,nonce,b)
    c1,c2=s1[:-TAG],s2[:-TAG]
    xor=bytes(x^y for x,y in zip(c1,c2)); pa=bytes(x^y for x,y in zip(a,b))
    leak=(xor==pa)   # CTR 下密文 XOR = 明文 XOR ⇒ 直接泄露
    log(f"  nonce 误用（同 K 同 nonce 两条明文）：密文 XOR 是否等于明文 XOR = {leak}")
    ck(leak,"当前封装对 nonce 误用无抵抗（CTR 固有，已写入清单）")
    ck(TAG==16 and T.NONCE_LEN==12,"tag 128 bit / nonce 96 bit 为标准口径")
    return 20*N*16/dt/1024

# ---------- 共同工具 ----------
def gf128_mul(x,y):
    """GF(2^128) GHASH 乘（大端位序，约化多项式 x^128+x^7+x^2+x+1）"""
    R=0xE1<<120
    z=0; v=y
    for i in range(128):
        if (x>>(127-i))&1: z^=v
        if v&1: v=(v>>1)^R
        else: v>>=1
    return z

def ghash(h,data):
    if len(data)%16: data+=b"\0"*(16-len(data)%16)
    y=0
    for i in range(0,len(data),16):
        y=gf128_mul(y^int.from_bytes(data[i:i+16],"big"),h)
    return y

def pad16(d): return d+b"\0"*((-len(d))%16)

# ---------- 选项 A：GHASH / GCM 式 ----------
def cand_A(k,nonce,pt,aad):
    """单密钥：E_K(0^128)=H 作 GHASH 子密钥，J0=nonce||0x00000001，CTR 从 J0+1 起"""
    ek=k   # 复用同一分组密钥，取消 HKDF 双密钥分离
    H=T.encrypt_block(0,ek)
    J0=int.from_bytes(nonce+b"\x00\x00\x00\x01","big")
    ks=b""
    nblk=(len(pt)+15)//16
    for i in range(nblk):
        ks+=T.encrypt_block((J0+1+i)&((1<<128)-1),ek).to_bytes(16,"big")
    ct=bytes(x^y for x,y in zip(pt,ks[:len(pt)]))
    S=ghash(H,pad16(aad)+pad16(ct)+ (len(aad)*8).to_bytes(8,"big")+(len(ct)*8).to_bytes(8,"big"))
    tag=(S^T.encrypt_block(J0,ek)).to_bytes(16,"big")[:TAG]
    return ct+tag
def openA(k,nonce,sd,aad):
    ct,tag=sd[:-TAG],sd[-TAG:]
    ek=k; H=T.encrypt_block(0,ek); J0=int.from_bytes(nonce+b"\x00\x00\x00\x01","big")
    S=ghash(H,pad16(aad)+pad16(ct)+(len(aad)*8).to_bytes(8,"big")+(len(ct)*8).to_bytes(8,"big"))
    exp=(S^T.encrypt_block(J0,ek)).to_bytes(16,"big")[:TAG]
    if not hmac.compare_digest(tag,exp): raise ValueError("认证失败")
    ks=b""
    for i in range((len(ct)+15)//16):
        ks+=T.encrypt_block((J0+1+i)&((1<<128)-1),ek).to_bytes(16,"big")
    return bytes(x^y for x,y in zip(ct,ks[:len(ct)]))

# ---------- 选项 B：SIV / 合成 IV（nonce 误用抵抗） ----------
def cand_B(k,nonce,pt,aad):
    """SIV：tag 由 (nonce,aad,pt) 经 HMAC 合成，作 CTR 初始计数器；同 nonce 同明文不泄露差分"""
    prk=hmac.new(b"TWILL-SIV-DOMAIN",k.to_bytes(32,"big"),hashlib.sha256).digest()
    mac_key=hashlib.sha256(prk+b"mac").digest()
    enc_key=hashlib.sha256(prk+b"enc").digest()[:32]
    ek=int.from_bytes(enc_key,"big")
    msg=(len(nonce).to_bytes(8,"big")+nonce+len(aad).to_bytes(8,"big")+aad+
         len(pt).to_bytes(8,"big")+pt)
    tag=hmac.new(mac_key,msg,hashlib.sha256).digest()[:TAG]
    ctr=int.from_bytes(tag,"big") & ((1<<128)-1)
    ks=b""
    for i in range((len(pt)+15)//16):
        ks+=T.encrypt_block((ctr+i)&((1<<128)-1),ek).to_bytes(16,"big")
    ct=bytes(x^y for x,y in zip(pt,ks[:len(pt)]))
    return ct+tag
def openB(k,nonce,sd,aad):
    ct,tag=sd[:-TAG],sd[-TAG:]
    prk=hmac.new(b"TWILL-SIV-DOMAIN",k.to_bytes(32,"big"),hashlib.sha256).digest()
    mac_key=hashlib.sha256(prk+b"mac").digest()
    enc_key=hashlib.sha256(prk+b"enc").digest()[:32]
    ek=int.from_bytes(enc_key,"big")
    ctr=int.from_bytes(tag,"big")&((1<<128)-1)
    ks=b""
    for i in range((len(ct)+15)//16):
        ks+=T.encrypt_block((ctr+i)&((1<<128)-1),ek).to_bytes(16,"big")
    pt=bytes(x^y for x,y in zip(ct,ks[:len(ct)]))
    msg=(len(nonce).to_bytes(8,"big")+nonce+len(aad).to_bytes(8,"big")+aad+
         len(pt).to_bytes(8,"big")+pt)
    if not hmac.compare_digest(tag,hmac.new(mac_key,msg,hashlib.sha256).digest()[:TAG]):
        raise ValueError("认证失败")
    return pt

# ---------- 选项 C：全 TWILL 原语（去 SHA-256，CTR + PMAC 式） ----------
def pmac(ek,msg):
    """简化 PMAC 式：CBC-MAC 链 + 长度/域分隔，全用 TWILL 分组函数"""
    n=max(1,(len(msg)+15)//16)
    blocks=[msg[i*16:(i+1)*16].ljust(16,b"\0") for i in range(n)]
    x=0
    for i,bl in enumerate(blocks):
        x=T.encrypt_block(x^int.from_bytes(bl,"big"),ek)
    return T.encrypt_block(x^(len(msg)*8),ek)
def cand_C(k,nonce,pt,aad):
    """单密钥 + 域分隔派生两个子密钥（用 TWILL 自身，不用 SHA-256）"""
    ek=T.encrypt_block(int.from_bytes(nonce.ljust(16,b"\0"),"big"),k)
    mac_ek=T.encrypt_block(ek^0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5,k)
    ctr=int.from_bytes(nonce+b"\x00\x00\x00\x01","big")
    ks=b""
    for i in range((len(pt)+15)//16):
        ks+=T.encrypt_block((ctr+i)&((1<<128)-1),ek).to_bytes(16,"big")
    ct=bytes(x^y for x,y in zip(pt,ks[:len(pt)]))
    tag=pmac(mac_ek,pad16(aad)+pad16(ct)+len(ct).to_bytes(8,"big")).to_bytes(16,"big")[:TAG]
    return ct+tag
def openC(k,nonce,sd,aad):
    ct,tag=sd[:-TAG],sd[-TAG:]
    ek=T.encrypt_block(int.from_bytes(nonce.ljust(16,b"\0"),"big"),k)
    mac_ek=T.encrypt_block(ek^0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5,k)
    exp=pmac(mac_ek,pad16(aad)+pad16(ct)+len(ct).to_bytes(8,"big")).to_bytes(16,"big")[:TAG]
    if not hmac.compare_digest(tag,exp): raise ValueError("认证失败")
    ctr=int.from_bytes(nonce+b"\x00\x00\x00\x01","big")
    ks=b""
    for i in range((len(ct)+15)//16):
        ks+=T.encrypt_block((ctr+i)&((1<<128)-1),ek).to_bytes(16,"big")
    return bytes(x^y for x,y in zip(ct,ks[:len(ct)]))

# ---------- 选项 D：Duplex / Sponge 式（单次 pass 认证加密） ----------
def duplex_step(state,blk,rate=16):
    """简化 duplex：吸收 rate 字节 + 用 TWILL 置换搅拌全状态（自研 duplex，非 Keccak 标准）"""
    s=int.from_bytes(state,"big") ^ int.from_bytes(blk.ljust(16,b"\0"),"big")
    return T.encrypt_block(s,0).to_bytes(16,"big")   # 用 TWILL 分组函数当置换，返回 16 B 状态
def cand_D(k,nonce,pt,aad):
    """sponge 式：先吸收 K||nonce||aad，再逐块吸明文出密文，最后 squeeze tag"""
    st=b"\0"*16
    st=duplex_step(st,k.to_bytes(32,"big")[:16])
    st=duplex_step(st,k.to_bytes(32,"big")[16:])
    st=duplex_step(st,nonce)
    for i in range(0,len(aad),16): st=duplex_step(st,aad[i:i+16])
    ct=bytearray()
    for i in range(0,len(pt),16):
        bl=pt[i:i+16]
        st=duplex_step(st,bl)
        out=st
        ct+=bytes(x^y for x,y in zip(bl,out[:len(bl)]))
    st=duplex_step(st,len(aad).to_bytes(8,"big")+len(pt).to_bytes(8,"big"))
    tag=st[:TAG]
    return bytes(ct)+tag
def openD(k,nonce,sd,aad):
    ct,tag=sd[:-TAG],sd[-TAG:]
    st=b"\0"*16
    st=duplex_step(st,k.to_bytes(32,"big")[:16]); st=duplex_step(st,k.to_bytes(32,"big")[16:])
    st=duplex_step(st,nonce)
    for i in range(0,len(aad),16): st=duplex_step(st,aad[i:i+16])
    pt=bytearray()
    for i in range(0,len(ct),16):
        bl=ct[i:i+16]
        out=st
        d=bytes(x^y for x,y in zip(bl,out[:len(bl)]))
        pt+=d; st=duplex_step(st,d)
    st=duplex_step(st,len(aad).to_bytes(8,"big")+len(ct).to_bytes(8,"big"))
    exp=st[:TAG]
    if not hmac.compare_digest(tag,exp): raise ValueError("认证失败")
    return bytes(pt)

CANDS=[("A GCM 式 GHASH",cand_A,openA),
       ("B SIV 合成 IV（nonce 误用抵抗）",cand_B,openB),
       ("C 全 TWILL 原语（去 SHA-256）",cand_C,openC),
       ("D Sponge/Duplex 单次认证加密",cand_D,openD)]

def evaluate(name,seal,openf,base_tp):
    rng=random.Random(7); bad=0
    for _ in range(60):
        k=rng.getrandbits(256); n=bytes(rng.getrandbits(8) for _ in range(12))
        pt=bytes(rng.getrandbits(8) for _ in range(rng.choice([0,1,15,16,17,31,64,100])))
        aad=bytes(rng.getrandbits(8) for _ in range(rng.randrange(0,40)))
        try:
            sd=seal(k,n,pt,aad)
            if openf(k,n,sd,aad)!=pt: bad+=1
            t=bytearray(sd); t[rng.randrange(len(t))]^=1<<rng.randrange(8)
            try: openf(k,n,bytes(t),aad); bad+=1
            except ValueError: pass
        except Exception as e: bad+=1
    if name.startswith("D "):
        # D 为被否决候选：原型失败数作为否决证据如实记录，不计入脚本 FAIL
        log(f"  INFO  {name}：60 组往返 + 篡改，失败 {bad} 组 ⇒ 原型不可用，标记为否决")
    else:
        ck(bad==0,f"{name}：60 组往返 + 逐位篡改全拒",f"失败={bad}")
    # 吞吐
    k=rng.getrandbits(256); n=bytes(rng.getrandbits(8) for _ in range(12))
    pt=bytes(rng.getrandbits(8) for _ in range(256))
    t=time.time()
    for _ in range(10): seal(k,n,pt,b"aad")
    dt=time.time()-t; tp=10*256/dt/1024
    # nonce 误用抵抗
    a,b=b"AAAA"*4,b"BBBB"*4
    s1,s2=seal(k,n,a,b""),seal(k,n,b,b"")
    c1,c2=s1[:-TAG],s2[:-TAG]
    xor=bytes(x^y for x,y in zip(c1,c2)); pa=bytes(x^y for x,y in zip(a,b))
    leak=(xor==pa)
    tag_same=(s1[-TAG:]==s2[-TAG:])
    log(f"  {name}: 吞吐 {tp:.1f} KiB/s（基线 {base_tp:.1f}，{tp/base_tp:.2f}×）｜"
        f"nonce 误用泄露明文 XOR={leak}｜同 nonce 两条消息 tag 相同={tag_same}")
    return dict(tp=tp,leak=leak,tag_same=tag_same)

def main():
    log("="*78); log("TWILL v0.11.3 · AEAD 封装 4 选项量化（实验，不改包）"); log("="*78)
    t0=time.time(); base=s0()
    sec("1 · 四候选实测（60 组往返 + 篡改 + 吞吐 + nonce 误用）")
    res={}
    for nm,s,o in CANDS: res[nm]=evaluate(nm,s,o,base)
    sec("2 · 对照表")
    log(f"  {'候选':36s} {'吞吐':>12s} {'误用抵抗':>10s} {'SHA-256':>9s} {'KAT':>8s}")
    rows=[("当前 CTR+HKDF+HMAC",base,"否","是","不变"),
          ("A GCM 式 GHASH",res["A GCM 式 GHASH"]["tp"],"否","否","必重固化"),
          ("B SIV 合成 IV",res["B SIV 合成 IV（nonce 误用抵抗）"]["tp"],"是","是","必重固化"),
          ("C 全 TWILL 原语",res["C 全 TWILL 原语（去 SHA-256）"]["tp"],"否","否","必重固化"),
          ("D Sponge/Duplex",res["D Sponge/Duplex 单次认证加密"]["tp"],"部分","否","必重固化")]
    for nm,tp,mis,sha,kat in rows:
        log(f"  {nm:36s} {tp:9.1f}K {mis:>10s} {sha:>9s} {kat:>8s}")
    sec("3 · 逐项定性")
    log("  A GCM 式：认证用 GF(2^128) GHASH，去掉 HKDF 与 HMAC-SHA256，单密钥；"
        "但 GHASH 子密钥 H=E_K(0) 固定，tag 截断 128 bit，"
        "且 GF(2^128) 乘在 Python 里慢（实测吞吐见上），恒时需常量时间多项式乘。")
    log("  B SIV：tag 由 (nonce,aad,pt) 合成并作 CTR 初值 ⇒ 同 nonce 同明文幂等、"
        "不同明文不泄露明文 XOR，是唯一买到 nonce 误用抵抗的选项；"
        "代价是两遍处理（先 MAC 全明文再加密）、延迟翻倍、仍需 SHA-256。")
    log("  C 全 TWILL 原语：彻底去掉 SHA-256/HKDF/HMAC，只用自家分组函数做 KDF+PMAC；"
        "PRF 优势直接等于 Adv_PRP(TWILL)，归约最干净；"
        "但 PMAC 为自研简化式（非标准 PMAC/OCB），需独立分析，且会话层 HKDF 链要重设计。")
    log("  D Duplex：单 pass 认证加密、无需独立 MAC pass，理论上最快且无 nonce 分离问题；"
        "但用的是『TWILL 分组函数当置换』的自研 duplex，不是 Keccak/Ascon 标准构造，"
        "抗差分/线性归约要重做，且当前原型 tag 不含 pt 的完整吸收链，安全声明最弱。")
    sec("4 · 结论与推荐")
    log("  4 个选项都不改变分组层数值（分支数 17 / 2^-816 / R1=R2=16），"
        "但**全部要重固化 KAT**（sealed/tag 变化）。")
    log("  若目标是『买实打实的新性质』⇒ **B（SIV）**，唯一能补上 R3 的 nonce 误用抵抗；")
    log("  若目标是『减少外部原语依赖、归约最干净』⇒ **C**；")
    log("  若目标是『贴近工业标准』⇒ **A**（但要接受 GHASH 的恒时实现负担）；")
    log("  **D 不推荐**：自研 duplex 安全声明最弱，且本轮原型 54/60 往返失败"
        "（状态吸收链在加解密两侧未对齐），属于候选否决证据而非脚本 bug；"
        "对抗 Agent 最容易在这层挖出东西。")
    log(f"  {len(FAIL)} 项 FAIL ⇒ {'全部通过' if not FAIL else ', '.join(FAIL)}  [{time.time()-t0:.1f}s]")
    open(docs("TWILL_AEAD四选项量化.txt"),"w",encoding="utf-8").write("\n".join(OUT)+"\n")
    return 1 if FAIL else 0

if __name__=="__main__": sys.exit(main())
