"""共享流水线:探测 → 初筛 → AI 研判 → 独立复核 → 报告。CLI 与 Web 服务共用。"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, List, Optional

from .ai_analyst import analyze, provider_label
from .config import ScanConfig
from .models import Endpoint, dumps
from .probe import ProbeSession
from .report import build_html_report, build_report
from .safety import RateLimiter, StopSwitch
from .screening import screen
from .sarif import build_sarif, dumps_sarif
from .verifier import CONFIRMED, Verifier


async def run_pipeline(cfg: ScanConfig, endpoints: List[Endpoint], out_dir: Path,
                       stop: Optional[StopSwitch] = None,
                       no_verify: bool = False,
                       no_ai: bool = False) -> Dict:
    """执行完整链路并落盘,返回摘要(dict,可直接作 API 响应)。"""
    stop = stop or StopSwitch()
    limiter = RateLimiter(cfg.min_interval_ms)
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()

    async with ProbeSession(cfg, limiter=limiter, switch=stop) as s:
        results = await s.run(endpoints)
    sr = screen(cfg, endpoints, results)

    ai_verdicts = {} if no_ai else analyze(cfg, sr.candidates, results)
    ai_mode = "跳过" if no_ai else provider_label(cfg)

    verdicts = []
    if not no_verify:
        verdicts = await Verifier(cfg, limiter=limiter, switch=stop).verify_all(sr.candidates)
        # 存疑项复测:回收真实资源ID后重试(把"资源不存在"变成结论)
        from .idresolve import IdResolver
        verdicts = await IdResolver(cfg, limiter=limiter, switch=stop).retest(verdicts, results)
    elapsed = time.monotonic() - t0

    # 敏感文件探测(source map / .git / .env 等)
    sensitive_files = []
    try:
        from .sensfiles import SensitiveFileChecker
        sensitive_files = await SensitiveFileChecker(cfg, limiter=limiter, switch=stop).check()
    except Exception:
        pass

    payload = {
        "meta": {"base_url": cfg.base_url, "elapsed_s": round(elapsed, 2),
                 "endpoints": len(endpoints), "verified": not no_verify,
                 "ai_mode": ai_mode},
        "candidates": sr.candidates,
        "ai_verdicts": list(ai_verdicts.values()),
        "verdicts": verdicts,
        "cleared": sr.cleared,
        "unreachable": sr.unreachable,
        "public_ok": sr.public_ok,
        "probe_results": results,
        "sensitive_files": sensitive_files,
    }
    (out_dir / "scan_result.json").write_text(dumps(payload), encoding="utf-8")
    (out_dir / "report.md").write_text(
        build_report(cfg, endpoints, sr, verdicts, ai_verdicts=ai_verdicts, ai_mode=ai_mode,
                     sensitive_files=sensitive_files),
        encoding="utf-8")
    (out_dir / "report.html").write_text(
        build_html_report(cfg, endpoints, sr, verdicts, ai_verdicts=ai_verdicts, ai_mode=ai_mode,
                          sensitive_files=sensitive_files),
        encoding="utf-8")
    # SARIF 2.1.0(GitHub Code Scanning / CI 集成)
    (out_dir / "report.sarif").write_text(
        dumps_sarif(build_sarif(cfg, endpoints, sr, verdicts, sensitive_files)),
        encoding="utf-8")

    confirmed = [v.endpoint_id for v in verdicts if v.status == CONFIRMED]
    refuted = [v.endpoint_id for v in verdicts if v.status == "refuted"]
    inconclusive = [v.endpoint_id for v in verdicts if v.status == "inconclusive"]
    return {
        "base_url": cfg.base_url,
        "endpoints": len(endpoints),
        "candidates": [c.endpoint.id for c in sr.candidates],
        "sensitive_files": sensitive_files,
        "confirmed": confirmed,
        "refuted": refuted,
        "inconclusive": inconclusive,
        "cleared": len(sr.cleared),
        "unreachable": len(sr.unreachable),
        "ai_mode": ai_mode,
        "elapsed_s": round(elapsed, 2),
        "report": str(out_dir / "report.md"),
    }
