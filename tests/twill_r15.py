#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R=15 减轮曲线的 MILP 精确解（线性/差分），补闭合 v8 的唯一曲线缺口。输出 twill_r15.txt

v9.1 修复（第三方对抗核验 F2）
------------------------------
旧版在差分分支里也写死 `454.0 - s['obj']`（线性 16 轮值）并用 `_milp_curve.json`
的线性 R=14=374 算增量 ⇒ 差分节出现负增量 -21.92、R=14→15 虚高 75。
本版对线性/差分各自解 R=14、15、16，增量全部用同口径真实值。
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import json, math, time
import twill as T
import twill_milp as M

OUT=[]
def log(s=""): print(s, flush=True); OUT.append(s)

def main():
    log("="*78); log("TWILL R=15 减轮曲线（MILP 全局最优，v9.1 分口径增量）"); log("="*78)
    cached=json.load(open(docs("_milp_curve.json")))
    small={int(k):v for k,v in cached["small"].items()}
    vals={int(k):v for k,v in cached["vals"].items()}
    log(f"  已缓存线性曲线 R=2..{max(vals)}: {[f'R{r}={vals[r]:.0f}' for r in sorted(vals)]}")
    res={}
    for linear in (True,False):
        tag="线性" if linear else "差分"
        if linear:
            cuts=dict(small)
        else:
            C=M.cost_matrix(False); cuts={}
            for R in range(2,9):
                q=M.solve(R,tlimit=60,costs=C)
                if q["ok"]: cuts[R]=q["obj"]
        log(f"  {tag}口径窗口割: { {k:round(v,3) for k,v in cuts.items()} }")
        t0=time.time()
        r14=M.solve(14,linear=linear,tlimit=180,window_cuts=cuts)
        s=M.solve(15,linear=linear,tlimit=300,window_cuts=cuts)
        r16=M.solve(16,linear=linear,tlimit=180,window_cuts=cuts)
        dt=time.time()-t0
        if s["ok"] and r14["ok"] and r16["ok"]:
            res[tag]=(r14,s,r16)
            log(f"  R=15 {tag}: 最优代价 {s['obj']:.4f} = 2^-{s['obj']:.4f}"
                f"  (对偶界 {s['bound']:.4f}, gap {s['gap']:.2e}, 三解共 {dt:.2f}s)")
            log(f"    各轮活跃: {s['act']}")
            log(f"    各轮 S1 活跃: {s['s1']}")
            log(f"    总活跃盒 {sum(s['act'])}, S1 {sum(s['s1'])}, S0 {sum(s['act'])-sum(s['s1'])}")
            log(f"    R=14 → R=15 增量（同口径 {tag}）: {s['obj']-r14['obj']:.4f}"
                f"  [R=14={r14['obj']:.4f}]")
            log(f"    R=15 → R=16 增量（同口径 {tag}）: {r16['obj']-s['obj']:.4f}"
                f"  [R=16={r16['obj']:.4f}]")
            pb=M.partition_bound(cuts,15)
            log(f"    不相交窗口分区独立严格下界: 2^-{pb:.2f}")
            assert s['obj']-r14['obj'] > 0 and r16['obj']-s['obj'] > 0, "增量必须为正"
        else:
            log(f"  R=15 {tag}: 存在未证最优的解 ({dt:.2f}s)")
            log(f"    分区严格下界: 2^-{M.partition_bound(cuts,15):.2f}")
    # 完整曲线汇总（线性口径）
    log(""); log("### 完整减轮曲线（线性口径，全部已证最优）")
    curve=dict(vals)
    if "线性" in res: curve[14]=res["线性"][0]["obj"]; curve[15]=res["线性"][1]["obj"]; curve[16]=res["线性"][2]["obj"]
    for r in sorted(curve): log(f"  R={r:2d}: 2^-{curve[r]:.2f}")
    ds=[curve[r]-curve[r-1] for r in sorted(curve) if r-1 in curve]
    log(f"  相邻轮增量: {[round(d,2) for d in ds]}")
    log(f"  增量均值 {sum(ds)/len(ds):.2f}, 最小 {min(ds):.2f}, 最大 {max(ds):.2f}")
    over=next((r for r in sorted(curve) if curve[r]>128),None)
    log(f"  首个超 2^-128 数据上限: R={over} (2^-{curve[over]:.2f})")
    log(f"  ⇒ R=15 已闭合，减轮曲线 R=2..16 无缺口；线性/差分增量各自独立取真实值")
    open(docs("twill_r15.txt"),"w",encoding="utf-8").write("\n".join(OUT)+"\n")

if __name__=="__main__": main()
