#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v0.11.0 单 trail 退化归因 + 动态盒候选构造的谱/16 轮 MILP 对比。
不改包、不改算法，只做实验给修复方案定数字。
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import sys, os, math, random, hashlib, itertools
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import twill as T
from twill_v11_analysis import ddt_of, lat_of, anf_deg, solve16

OUT=[]
def log(s=""): print(s,flush=True); OUT.append(s)
def sec(s): log(""); log(f"### {s}")

KS=[0]+[random.Random(9000+i).getrandbits(256) for i in range(7)]

def zs_for(k):
    rk=T.key_schedule(k)
    return [(rk[r-1].to_bytes(16,'big')+rk[r].to_bytes(16,'big')+
             hashlib.sha256(rk[r-1].to_bytes(16,'big')+rk[r].to_bytes(16,'big')).digest())
            for r in range(1,T.ROUNDS+1)]

def aff_from_bits(z, off):
    return T._aff_from_bits(z, off)   # 位偏移口径（与 dyn_ctx 一致）

# ---------------- 候选构造 ----------------
def cand_A(z,t):
    """当前 v0.11.0：复合双幂 A2((A1((v^k1)^e1)^k2)^e2)^β"""
    e1,e2=T.DYN_E[t]; base=t*20
    k1,k2,beta=z[base],z[base+1],z[base+2]
    c1=aff_from_bits(z,(base+3)*8); c2=aff_from_bits(z,(base+10)*8)
    p1,p2=T._POW_TAB[e1],T._POW_TAB[e2]
    a1,a2=T._aff_tab(c1),T._aff_tab(c2)
    return bytes(a2[p2[a1[p1[v^k1]]^k2]]^beta for v in range(256))

def cand_B(z,t):
    """单层逆幂 + 动态仿射：A((v^k)^254)^β（谱与 AES 类仿射等价，恒最优）"""
    base=t*20
    k,beta=z[base],z[base+2]
    cols=aff_from_bits(z,(base+3)*8)
    a=T._aff_tab(cols); p=T._POW_TAB[254]
    return bytes(a[p[v^k]]^beta for v in range(256))

def cand_C(z,t):
    """B 的两层版本（更贴『幂函数叠非线性』）：A2((A1((v^k1)^254)^k2)^254)^β"""
    base=t*20
    k1,k2,beta=z[base],z[base+1],z[base+2]
    c1=aff_from_bits(z,(base+3)*8); c2=aff_from_bits(z,(base+10)*8)
    a1,a2=T._aff_tab(c1),T._aff_tab(c2); p=T._POW_TAB[254]
    return bytes(a2[p[a1[p[v^k1]]^k2]]^beta for v in range(256))

def cand_D(z,t):
    """混合：t=0 用谱最优逆幂盒，t=1 用复合双幂（保留不同代数结构 + 织纹约束）"""
    return cand_B(z,0) if t==0 else cand_A(z,1)

CANDS=[("A 当前复合双幂",cand_A),("B 单层逆幂+动态仿射",cand_B),
       ("C 双逆幂叠仿射",cand_C),("D 混合(最优/复合)",cand_D)]

def spectrum(fn):
    dd,ll,deg=[],[],[]; tabs={0:set(),1:set()}
    for k in KS:
        for r,z in enumerate(zs_for(k),1):
            for t in (0,1):
                s=fn(z,t)
                assert sorted(s)==list(range(256)), "非双射"
                D,L=ddt_of(s),lat_of(s)
                dd.append(int(D.max())); ll.append(int(np.abs(L).max()))
                deg.append(min(anf_deg(s,c) for c in range(8)))
                tabs[t].add(s)
    return dict(dd=dd,ll=ll,deg=deg,uniq=(len(tabs[0]),len(tabs[1])),n=len(dd))

def milp16(ll,dd):
    """用观测最弱谱作每盒代价，分支数 17 模型，r1>=16，窗口割注入"""
    lcost=-2*math.log2(max(ll)/128.0)
    dcost=-math.log2(max(dd)/256.0)
    C=np.full((16,16),0.0)
    out={}
    for tag,cost in (("线性",lcost),("差分",dcost)):
        M=np.full((16,16),cost)
        curve={}
        for R in range(2,9):
            q=solve16(R,M,tl=60)
            if q["ok"]: curve[R]=q["obj"]
        cuts=[]
        for L,v in curve.items():
            for r0 in range(0,16-L+1):
                d=np.zeros(16*16)
                for k in range(L):
                    for i in range(16): d[(r0+k)*16+i]=M[r0+k][i]
                cuts.append((d,v))
        q=solve16(16,M,cuts=cuts,r1_min=16,tl=240)
        out[tag]=(q["obj"] if q["ok"] else None, q.get("gap") if q["ok"] else None,
                  sum(q["act"]) if q["ok"] else None)
    return lcost,dcost,out

def main():
    log("="*78); log("v0.11.0 单 trail 退化归因 + 动态盒候选对比（实验，不改包）"); log("="*78)
    sec("0 · 账目分解：为什么 454/557.30 → 368.87/544")
    log("  旧版（4×4 MDS，分支数 5）：16 轮活跃盒 100，线性 454 bit ⇒ 平均 4.540 bit/盒；")
    log("                              差分 557.30 bit ⇒ 平均 5.573 bit/盒")
    log("  新版（16×16 MDS，分支数 17）：16 轮活跃盒 136（+36%），")
    log(f"    线性最弱代价 = -2log2(50/128) = 2.7123 bit/盒 ⇒ 136×2.7123 = {136*2.7123:.2f} bit")
    log(f"    差分最弱代价 = -log2(16/256) = 4.0000 bit/盒 ⇒ 136×4 = 544.00 bit")
    log("  ⇒ 活跃盒 +36%，但每盒代价 -40%(线性)/-28%(差分) ⇒ 净退化，")
    log("    与用户观察一致：线性 -85.13 bit、差分 -13.30 bit")
    log("  根因不在 MDS（分支数 17 是真实增益），在复合双幂动态盒的谱退化")

    sec("1 · 四种动态盒构造实测（8 密钥 × 16 轮 × 2 盒 = 256 张/构造）")
    res={}
    for name,fn in CANDS:
        sp=spectrum(fn)
        lc,dc,mil=milp16(sp["ll"],sp["dd"])
        res[name]=(sp,lc,dc,mil)
        log(f"  {name}:")
        log(f"    DDT {min(sp['dd'])}~{max(sp['dd'])} (均值 {np.mean(sp['dd']):.2f}) | "
            f"LAT {min(sp['ll'])}~{max(sp['ll'])} (均值 {np.mean(sp['ll']):.2f}) | "
            f"ANF最小次数 {min(sp['deg'])}~{max(sp['deg'])} | 互异 {sp['uniq']}/{sp['n']//2}")
        log(f"    每盒代价 线性 {lc:.4f} / 差分 {dc:.4f} bit ⇒ "
            f"16 轮 MILP 线性 2^-{mil['线性'][0]:.2f} (gap={mil['线性'][1]:.1e}, 活跃盒 {mil['线性'][2]}) / "
            f"差分 2^-{mil['差分'][0]:.2f} (gap={mil['差分'][1]:.1e})")
    sec("2 · 与旧版基线对照")
    log("  ≤v10.5 静态盒 + 4×4 MDS：线性 2^-454.00 / 差分 2^-557.30（活跃盒 100）")
    for name,(sp,lc,dc,mil) in res.items():
        dl=mil['线性'][0]-454.0; dd=mil['差分'][0]-557.30
        log(f"  {name:22s}: 线性 {'+' if dl>0 else ''}{dl:.2f} bit / 差分 {'+' if dd>0 else ''}{dd:.2f} bit "
            f"（相对旧版，正=更强）")
    sec("3 · 结论")
    log("  用户观察成立；这是『动态盒谱代价』压过『分支数增益』的净效应，不是 MDS 的问题。")
    log("  若构造保持 DDT4/LAT16 最优谱且逐轮互异，分支数 17 会把 16 轮界推到 ~2^-816 量级。")
    open(docs("TWILL_v0.11.0_SBox权衡实验.txt"),"w",encoding="utf-8").write("\n".join(OUT)+"\n")
    return 0

if __name__=="__main__": sys.exit(main())
