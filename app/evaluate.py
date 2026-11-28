"""三阶段效果评估:对同一批接口,对比 仅规则 / 规则+AI / 完整三段 的结果与标准答案。

用法:python -m app.cli evaluate --task task.json --gt demo_target/ground_truth.json
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List, Optional, Set

from .ai_analyst import analyze, provider_label
from .config import ScanConfig
from .models import Endpoint, dumps
from .probe import ProbeSession
from .safety import RateLimiter, StopSwitch
from .screening import ScreeningResult, screen
from .verifier import CONFIRMED, Verifier


def _metrics(reported: Set[str], gt: Dict[str, dict]) -> Dict:
    vuln = {k for k, v in gt.items() if v.get("vulnerable")}
    safe = {k for k, v in gt.items() if not v.get("vulnerable")}
    tp = sorted(reported & vuln)
    fp = sorted(reported & safe)
    fn = sorted(vuln - reported)
    prec = len(tp) / (len(tp) + len(fp)) if (tp or fp) else None
    rec = len(tp) / len(vuln) if vuln else None
    return {"reported": sorted(reported), "tp": tp, "fp": fp, "fn": fn,
            "precision": round(prec, 3) if prec is not None else None,
            "recall": round(rec, 3) if rec is not None else None}


async def evaluate(cfg: ScanConfig, endpoints: List[Endpoint], out_dir: Path,
                   gt: Dict[str, dict], stop: Optional[StopSwitch] = None) -> Dict:
    stop = stop or StopSwitch()
    limiter = RateLimiter(cfg.min_interval_ms)
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()

    async with ProbeSession(cfg, limiter=limiter, switch=stop) as s:
        results = await s.run(endpoints)
    sr: ScreeningResult = screen(cfg, endpoints, results)
    ai = analyze(cfg, sr.candidates, results)
    verdicts = await Verifier(cfg, limiter=limiter, switch=stop).verify_all(sr.candidates)
    elapsed = time.monotonic() - t0

    stage_a = {c.endpoint.id for c in sr.candidates}                       # 仅规则
    stage_b = {k for k, v in ai.items() if v.conclusion == "suspect_missing_auth"}  # +AI 研判
    confirmed = {v.endpoint_id for v in verdicts if v.status == CONFIRMED}
    stage_c = confirmed                                                     # +独立复核(全部候选)
    stage_d = confirmed & stage_b                                           # 推荐串联:AI 过滤后再复核

    table = {
        "meta": {"base_url": cfg.base_url, "elapsed_s": round(elapsed, 2),
                 "ai_mode": provider_label(cfg), "gt_size": len(gt)},
        "A_rules_only": _metrics(stage_a, gt),
        "B_rules_plus_ai": _metrics(stage_b, gt),
        "C_full_pipeline": _metrics(stage_c, gt),
        "D_ai_then_verify": _metrics(stage_d, gt),
        "refuted_by_verifier": [v.endpoint_id for v in verdicts if v.status == "refuted"],
        "inconclusive": [v.endpoint_id for v in verdicts if v.status == "inconclusive"],
    }
    (out_dir / "evaluate.json").write_text(
        json.dumps(table, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "evaluate_report.md").write_text(render(table), encoding="utf-8")
    return table


def _row(name: str, m: Dict) -> str:
    prec = f"{m['precision']:.1%}" if m["precision"] is not None else "-"
    rec = f"{m['recall']:.1%}" if m["recall"] is not None else "-"
    return (f"| {name} | {len(m['reported'])} | {len(m['tp'])} | {len(m['fp'])} | "
            f"{len(m['fn'])} | {prec} | {rec} |")


def render(table: Dict) -> str:
    L = [
        "# 三阶段效果对比(对同一批接口与标准答案)",
        "",
        f"- 目标:`{table['meta']['base_url']}` · 耗时 {table['meta']['elapsed_s']}s · "
        f"AI:{table['meta']['ai_mode']} · 标准答案 {table['meta']['gt_size']} 个接口",
        "",
        "| 阶段 | 报出数 | 正确 TP | 误报 FP | 漏报 FN | 精确率 | 召回率 |",
        "|---|---|---|---|---|---|---|",
        _row("A 仅规则初筛", table["A_rules_only"]),
        _row("B 规则+AI 研判", table["B_rules_plus_ai"]),
        _row("C 规则+复核(AI 仅旁路)", table["C_full_pipeline"]),
        _row("D 串联:AI 过滤后再复核", table["D_ai_then_verify"]),
        "",
    ]
    c = table["C_full_pipeline"]
    if c["fp"]:
        L += ["**C 阶段误报明细**:" + ", ".join(f"`{x}`" for x in c["fp"]), ""]
    if c["fn"]:
        L += ["**C 阶段漏报明细**:" + ", ".join(f"`{x}`" for x in c["fn"]), ""]
    if table["refuted_by_verifier"]:
        L += ["复核层否决(初筛候选被排除):" + ", ".join(f"`{x}`" for x in table["refuted_by_verifier"]), ""]
    if table["inconclusive"]:
        L += ["存疑待人工:" + ", ".join(f"`{x}`" for x in table["inconclusive"]), ""]
    return "\n".join(L)


# evaluate.py 内部也调 run_pipeline → 会写 scan_result.json
# 修复:evaluate 后把最新 scan_result 覆盖到 out/ 下,确保一致
