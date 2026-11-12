"""M1 命令行入口:一条命令跑完 清单导入 → 双请求探测 → 规则初筛,输出 JSON + Markdown。

用法:
    python -m app.cli scan --task task.json
task.json 示例见 examples/task_demo.json:
    {
      "base_url": "http://127.0.0.1:8000",
      "auth_headers": {"Cookie": "session=xxx"},
      "leak_marker": "UNAUTH-MARK-xxxx",
      "inventory": "examples/openapi.yaml",     # 或 .csv 手工清单
      "public_paths": ["/health"],
      "out_dir": "runs/demo"
    }
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import List

from .config import ScanConfig
from .inventory import load_inventory
from .models import dumps
from .pipeline import run_pipeline


def load_task(path: str | Path):
    t = json.loads(Path(path).read_text(encoding="utf-8"))
    inv = t.pop("inventory")
    public_paths = t.pop("public_paths", [])
    out_dir = t.pop("out_dir", "runs/scan")
    cfg = ScanConfig(**t)
    return cfg, inv, public_paths, Path(out_dir)


def cmd_scan(args) -> int:
    cfg, inv_path, public_paths, out_dir = load_task(args.task)
    endpoints = load_inventory(inv_path, public_paths=public_paths)
    if not endpoints:
        print(f"清单为空:{inv_path}", file=sys.stderr)
        return 2

    summary = asyncio.run(run_pipeline(cfg, endpoints, out_dir, no_verify=args.no_verify))

    print(f"[scan] 目标 {summary['base_url']} | 接口 {summary['endpoints']} "
          f"| 初筛候选 {len(summary['candidates'])} | 确认 {len(summary['confirmed'])} "
          f"| 有防护 {summary['cleared']} | 耗时 {summary['elapsed_s']}s")
    for eid in summary["confirmed"]:
        print(f"  [✔] {eid}")
    for eid in summary["refuted"]:
        print(f"  [✘] {eid}  (复核否决)")
    for eid in summary["inconclusive"]:
        print(f"  [?] {eid}  (存疑待人工)")
    print(f"[out] {summary['report']}")
    return 0


def cmd_evidence(args) -> int:
    """导出初筛候选的脱敏证据包,供离线模型/专家研判(配合 ai_verdicts_file 注入)。"""
    import asyncio as _aio
    from .ai_analyst import build_evidence
    from .probe import ProbeSession
    from .screening import screen as _screen
    cfg, inv_path, public_paths, out_dir = load_task(args.task)
    endpoints = load_inventory(inv_path, public_paths=public_paths)
    if not endpoints:
        print(f"清单为空:{inv_path}", file=sys.stderr)
        return 2

    async def run():
        async with ProbeSession(cfg) as s:
            return await s.run(endpoints)
    results = _aio.run(run())
    sr = _screen(cfg, endpoints, results)
    probe_by_id = {p.endpoint_id: p for p in results}
    packs = [build_evidence(c, probe_by_id.get(c.endpoint.id)) for c in sr.candidates]
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "evidence.json").write_text(dumps(packs), encoding="utf-8")
    print(f"[evidence] 初筛候选 {len(packs)} 个,证据包已导出:")
    for p in packs:
        print(f"  - {p['endpoint_id']}  理由={','.join(p['screening_reasons'])}")
    print(f"[out] {out_dir / 'evidence.json'}")
    return 0


def cmd_discover(args) -> int:
    """自动发现目标接口,打印 CSV 清单。"""
    import asyncio as _aio
    from .discover import discover as _discover
    res = _aio.run(_discover(args.base_url, min_interval_ms=args.interval))
    print(f"[discover] 发现 {len(res.endpoints)} 个接口 | OpenAPI文档: "
          f"{'是' if res.openapi_found else '否'} | 来源: {res.sources or '仅探测'}")
    print(res.to_csv())
    return 0


def cmd_evaluate(args) -> int:
    import asyncio as _aio
    from .evaluate import evaluate
    cfg, inv_path, public_paths, out_dir = load_task(args.task)
    endpoints = load_inventory(inv_path, public_paths=public_paths)
    if not endpoints:
        print(f"清单为空:{inv_path}", file=sys.stderr)
        return 2
    gt = json.loads(Path(args.gt).read_text(encoding="utf-8"))["endpoints"]
    table = _aio.run(evaluate(cfg, endpoints, out_dir, gt))
    print(f"[evaluate] 目标 {table['meta']['base_url']} | AI {table['meta']['ai_mode']}")
    for stage in ("A_rules_only", "B_rules_plus_ai", "C_full_pipeline", "D_ai_then_verify"):
        m = table[stage]
        print(f"  {stage:16s} 报出{len(m['reported']):3d}  TP{len(m['tp']):3d}  "
              f"FP{len(m['fp']):3d}  FN{len(m['fn']):3d}")
    print(f"[out] {out_dir / 'evaluate_report.md'}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="unauth_scan")
    sub = p.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("scan", help="执行一次扫描任务")
    ps.add_argument("--task", required=True, help="任务配置 JSON 路径")
    ps.add_argument("--no-verify", action="store_true", help="只做初筛,跳过独立复核")
    ps.set_defaults(func=cmd_scan)
    pe = sub.add_parser("evaluate", help="对靶场跑三阶段效果对比")
    pe.add_argument("--task", required=True, help="任务配置 JSON 路径")
    pe.add_argument("--gt", required=True, help="标准答案 JSON(ground_truth)")
    pe.set_defaults(func=cmd_evaluate)
    pd_ = sub.add_parser("discover", help="自动发现目标接口")
    pd_.add_argument("--base-url", required=True, help="目标根地址")
    pd_.add_argument("--interval", type=int, default=100, help="探测间隔 ms")
    pd_.set_defaults(func=cmd_discover)
    pv = sub.add_parser("evidence", help="导出初筛候选证据包(供离线研判)")
    pv.add_argument("--task", required=True, help="任务配置 JSON 路径")
    pv.set_defaults(func=cmd_evidence)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
