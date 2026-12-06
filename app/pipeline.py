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

    # 首页壳指纹:识别"前端服务器对任意路径回 index.html"的 SPA 路由兜底(盲扫假漏洞来源)
    index_fp = ""
    try:
        import httpx as _hx
        async with _hx.AsyncClient(timeout=cfg.timeout_s, verify=False,
                                   follow_redirects=True) as _c:
            _r = await _c.get(cfg.base_url.rstrip("/") + "/")
            if _r.status_code == 200 and "html" in (_r.headers.get("content-type", "") or "").lower():
                from .safety import redact_text as _rt
                index_fp = _rt(_r.text or "", 2000)
    except Exception:
        index_fp = ""

    sr = screen(cfg, endpoints, results, index_fp=index_fp)

    ai_verdicts = {} if no_ai else analyze(cfg, sr.candidates, results)
    ai_mode = "跳过" if no_ai else provider_label(cfg)

    verdicts = []
    if not no_verify:
        verdicts = await Verifier(cfg, limiter=limiter, switch=stop,
                                  index_fp=index_fp).verify_all(sr.candidates)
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

    # 链式利用:从响应中提取泄露的 SECRET/密钥,尝试伪造 JWT 重入受保护接口
    chain_findings = []
    try:
        from .chain_exploit import extract_secrets, _try_hs256, forge_jwt_claims
        import httpx as _httpx
        # 收集所有探测响应中泄露的密钥
        all_secrets = []
        for pr in results:
            for snap in (pr.authed, pr.anon):
                if snap and snap.body_excerpt:
                    all_secrets.extend(extract_secrets(snap.body_excerpt))
        # 去重
        seen_vals = set()
        uniq_secrets = []
        for field, val, src in all_secrets:
            if val not in seen_vals:
                seen_vals.add(val)
                uniq_secrets.append((field, val))
        if uniq_secrets:
            # 找受保护接口(带凭证有数据/匿名被拒的)
            # 注意:匹配 anon_401 和 anon_500(威海 epxing 等系统用 500+error.nologin 代替 401)
            protected = [ep for ep in endpoints
                         if any(c["endpoint"] == ep.id and
                                ("anon_401" in c.get("reason", "") or
                                 "anon_500" in c.get("reason", "") or
                                 "app_auth_denied" in c.get("reason", ""))
                                for c in sr.cleared)]
            if protected:
                claims = forge_jwt_claims("unauth_scan_probe")
                for field, secret in uniq_secrets[:3]:
                    forged = _try_hs256(secret, "unauth_scan_probe")
                    if not forged:
                        continue
                    ok_count = 0
                    tested = []
                    async with _httpx.AsyncClient(verify=False, timeout=8) as client:
                        for ep in protected[:8]:
                            url = cfg.base_url.rstrip("/") + ep.path
                            await limiter.wait()
                            try:
                                r = await client.get(url, headers={"Authorization": "Bearer " + forged})
                                tested.append((ep.id, r.status_code))
                                if r.status_code == 200 and len(r.text) > 50:
                                    ok_count += 1
                            except Exception:
                                tested.append((ep.id, 0))
                    if ok_count >= 1:
                        chain_findings.append({
                            "secret_field": field,
                            "secret_value": secret[:8] + "…" + secret[-4:] if len(secret) > 12 else secret,
                            "algorithm": "HS256",
                            "forged_user": "unauth_scan_probe",
                            "protected_endpoints_tested": len(tested),
                            "ok_count": ok_count,
                            "tested_detail": [(eid[:40], code) for eid, code in tested],
                            "severity": "critical",
                            "description": f"泄露的 {field} 可用于伪造 JWT 并访问 {ok_count} 个受保护接口",
                        })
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
        "chain_findings": chain_findings,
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
        "sensitive_files": sensitive_files,
        "chain_findings": chain_findings,
        "ai_mode": ai_mode,
        "elapsed_s": round(elapsed, 2),
        "report": str(out_dir / "report.md"),
    }
