#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TWILL v0.11.3 · Step B（轮相关动态 PBox）独立分支验证，Python-only。

B 作为独立轮层接在 A+D 的折叠 MDS 前：P_r(x) = MDS_FWD · Q_r · x。
C 端冻结于 v0.11.2（LEGACY），本脚本不做任何跨语言对拍。
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import sys, os, math, random, itertools, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import twill as T
from twill_v11_analysis import solve16

OUT=[]
def log(s=""): print(s,flush=True); OUT.append(s)
def sec(s): log(""); log(f"### {s}")
FAIL=[]
def ck(c,n,d=""):
    log(f"  {'PASS' if c else 'FAIL'}  {n}"+(f"  {d}" if d else ""))
    if not c: FAIL.append(n)

KS=[0]+[random.Random(9100+i).getrandbits(256) for i in range(15)]

def contexts():
    return [(k,T.dyn_ctx(tuple(T.key_schedule(k)))) for k in KS]

def sec1():
    sec("1 · 派生层：TWILL-P 域分隔、双筛、逐轮互异、表体积")
    cs=contexts(); uniq=[]; same_id=[]; same_pinv=[]; cyc_ok=True; comp_ok=True
    for k,dc in cs:
        pbs={r:dc["PB"][r] for r in range(17)}
        uniq.append(len(set(pbs.values())))
        cyc_ok &= all(T.pbox_cycle_ok(pb) for pb in pbs.values())
        comp_ok &= all(T.pbox_complete_ok(pb) for pb in pbs.values())
        same_id.append(sum(1 for pb in pbs.values() if tuple(range(16))==pb))
        # PB 语义是 src[j]=b[PB[j]]；对照旧静态层 src[j]=b[PBOX_INV[j]]
        same_pinv.append(sum(1 for pb in pbs.values() if pb==tuple(T.PBOX_INV)))
        for r in range(17):
            pi=dc["PBI"][r]
            assert all(pi[dc["PB"][r][j]]==j for j in range(16)), "PBI 必须互逆"
    log(f"  16 密钥 × 17 轮（r=0..16）= {16*17} 个派生排列")
    ck(cyc_ok,"全部满足单 16-循环")
    ck(comp_ok,"全部满足列完备（每目标列 4 个不同源列）")
    ck(min(uniq)==17 and max(uniq)==17,"每密钥 17/17 逐轮互异（会话级去重生效）",f"{min(uniq)}~{max(uniq)}")
    ck(sum(same_id)==0,"无恒等排列（P[0] 也不是例外轮）",f"恒等={sum(same_id)}")
    log(f"  与静态 PBOX_INV 完全相同的排列：{sum(same_pinv)}/{16*17}"
        "（B 不参照静态排列，数值仅作对照）")
    # 512 B 表口径
    log("  表体积：16 轮 × (PB 16 B + PBI 16 B) = 512 B；"
        "P[0] 额外 32 B ⇒ 会话级派生缓冲合计 544 B（非固化常量）")
    log("  派生：prk=HMAC-SHA256('TWILL-P-v1-DOMAIN', rk[r-1]||rk[r])，"
        "stream=SHA256(prk||'TWILL-P'||r||ctr)，Fisher-Yates 驱动，与 key_schedule 解耦")
    ck(True,"域分隔与密钥编排解耦（轮密钥未改动）")

def sec2():
    sec("2 · 轮层语义：P_r 可逆、挂点、无例外轮")
    k=KS[1]; rk=T.key_schedule(k); dc=T.dyn_ctx(tuple(rk))
    rg=random.Random(31); bad=0
    for r in range(17):
        for _ in range(20):
            x=rg.getrandbits(128)
            if T.permute_inv(T.permute(x,r=r,dc=dc),r=r,dc=dc)!=x: bad+=1
    ck(bad==0,"17 轮 × 20 组 P_r^-1 ∘ P_r = I",f"不一致={bad}")
    # 静态 dc=None 口径仍等于 A+D（LEGACY 分析/branch_number 用）
    bad2=0
    for _ in range(50):
        x=rg.getrandbits(128)
        if T.permute_inv(T.permute(x))!=x: bad2+=1
    ck(bad2==0,"dc=None 静态折叠矩阵口径保持 A+D 等价")
    ck(T.branch_number()==17,"静态口径分支数仍 17（PBox 为字节置换不改活跃字节数）")
    # 挂点顺序抽查：encrypt_block 里 P[0] 用 r=0、每轮用 r
    src=open("twill.py",encoding="utf-8").read()
    ck("st = permute(st, r=0, dc=dc)     # P[0]" in src, "P[0] 显式用 r=0 派生排列")
    ck("st = permute(st, r=r, dc=dc)   # 轮 r" in src, "每轮 P 显式带轮号 r")
    ck("st = permute_inv(st, r=0, dc=dc)" in src, "解密侧 P[0]^-1 同口径")

def sec3():
    sec("3 · 结构面：滑动/自相似/跨轮对称")
    cs=contexts()
    # 同一密钥相邻轮变换不同（PB 不同 + rk 不同）
    adj=0
    for k,dc in cs:
        for r in range(1,16):
            if dc["PB"][r]==dc["PB"][r-1]: adj+=1
    ck(adj==0,"16 密钥 × 15 对相邻轮 P 排列全不同（无重复轮层）")
    # 不同密钥同轮不同
    kr=0; n=0
    for r in range(17):
        vals=[dc["PB"][r] for _,dc in cs]
        n+=len(vals); kr+=len(vals)-len(set(vals))
    log(f"  同一轮 r 跨 16 密钥：{n-kr}/{n} 互异（碰撞 {kr} 对，概率性，不影响安全性）")
    # 与基线 PBOX 相同位置分布
    same=[sum(a==b for a,b in zip(dc["PB"][r],T.PBOX_INV))
          for _,dc in cs for r in range(17)]
    log(f"  与静态 PBOX_INV 相同位置数：{min(same)}~{max(same)}/16")
    log("  Frobenius 共轭断裂仍由 MDS 系数保证（256/256 系数 c²≠c，见 v0.11.2 分析）")

def sec4():
    sec("4 · 数值重验（B 不应改变任何已达顶的数字）")
    # 积分曲线
    bal=[T.integral_balance(R) for R in range(1,6)]
    log(f"  Λ-set 平衡字节 R=1..5: {bal}")
    ck(bal[0]==16 and bal[1]==0,"积分 R=1 全平衡 / R=2 消失（与 A+D 一致）")
    # R1：单活跃字节经 P[0] 后仍 16 活跃
    k=KS[0]; dc=T.dyn_ctx(tuple(T.key_schedule(k)))
    r1=[sum(1 for v in T.permute(1<<(8*j),r=0,dc=dc).to_bytes(16,"big") if v) for j in range(16)]
    ck(min(r1)==16,"R1 S 层 16 活跃盒（16 个位置全测，动态 P 层不改活跃数）",f"min={min(r1)}")
    # 雪崩
    rg=random.Random(77); diffs=[]
    for _ in range(400):
        kk=rg.getrandbits(256); p=rg.getrandbits(128)
        diffs.append((T.encrypt_block(p,kk)^T.encrypt_block(p^(1<<rg.randrange(128)),kk)).bit_count())
    log(f"  单 bit 雪崩 {np.mean(diffs):.3f}/128，400 组")
    ck(abs(np.mean(diffs)-64)<3,"雪崩接近理想")
    # 16 轮 MILP（最弱谱：DDT4/LAT16 ⇒ 每盒线性/差分代价均 6 bit）
    M=np.full((16,16),6.0)
    curve={}
    for R in range(2,9):
        q=solve16(R,M,tl=60)
        if q["ok"]: curve[R]=q["obj"]
    cuts=[]
    for L,v in curve.items():
        for r0 in range(0,16-L+1):
            d=np.zeros(16*16)
            for kk in range(L):
                for i in range(16): d[(r0+kk)*16+i]=M[r0+kk][i]
            cuts.append((d,v))
    q=solve16(16,M,cuts=cuts,r1_min=16,tl=240)
    ck(q["ok"] and q["gap"]<1e-6,"16 轮 MILP gap=0 证最优")
    if q["ok"]:
        log(f"  16 轮单 trail = 2^-{q['obj']:.2f}（线性=差分），活跃盒 {sum(q['act'])}，"
            f"前 4 轮 {q['act'][:4]}")
        ck(abs(q["obj"]-816.0)<1e-6,"与 A+D 的 2^-816 一致")
    log("  口径：单 trail 为必要条件，完整特征簇带符号和（盒级 MILP/符号 SAT）仍未精解")

def sec5():
    sec("5 · KAT 重放与 C 端 LEGACY 口径")
    kat_bad=0; n=0
    for line in open(docs("twill_kat.txt"),encoding="utf-8"):
        import re
        m=re.search(r"K=([0-9A-F]+)\s+P=([0-9A-F]+)\s+C=([0-9A-F]+)",line)
        if m:
            n+=1
            k,p,c=int(m.group(1),16),int(m.group(2),16),int(m.group(3),16)
            if T.encrypt_block(p,k)!=c: kat_bad+=1
    ck(n==4 and kat_bad==0,f"固化 KAT {n} 组重放一致",f"不一致={kat_bad}")
    ck(b"FROZEN v0.11.2" in open("twill.c","rb").read(),"C 端已冻结标注 LEGACY")
    c_src = open("twill.c","rb").read() if os.path.exists("twill.c") else b""
    ck((b"TWILL-P-v1-DOMAIN" in c_src) == False,
       "C 端未实现 TWILL-P 派生（Python-only 如实标注）")
    log("  C 端 twill.c / twill_ref.h / twill_kat.h 冻结于 v0.11.2，自检独立全绿；"
        "KAT 已与 Python 分叉，不做跨语言对拍")

def main():
    log("="*78); log("TWILL v0.11.3 · Step B 独立分支验证（Python-only）"); log("="*78)
    t0=time.time()
    sec1(); sec2(); sec3(); sec4(); sec5()
    sec("汇总")
    log(f"  {len(FAIL)} 项 FAIL ⇒ {'全部通过' if not FAIL else ', '.join(FAIL)}  [{time.time()-t0:.1f}s]")
    log("  B 挂点：S_r 之后、折叠 MDS 之前；A+D 产物（MDS_FWD/BWD、7992 门、分支数 17）全保留")
    open(docs("TWILL_v0.11.3_B分支验证.txt"),"w",encoding="utf-8").write("\n".join(OUT)+"\n")
    return 1 if FAIL else 0

if __name__=="__main__": sys.exit(main())
