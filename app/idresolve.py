"""真实资源 ID 采集与存疑项复测。

黑盒探测用占位 ID(如 /api/reviews/1)会得到 404,无法判定鉴权。
本模块从全部响应快照(探测/复核/协商)中回收真实资源 ID,
对"存疑-404"类接口用真实 ID 重新匿名请求,把结论补全。
"""
from __future__ import annotations

import re
from typing import List, Optional

import httpx

from .config import ScanConfig
from .models import Endpoint, ProbeResult
from .safety import RateLimiter, StopSwitch
from .verifier import CONFIRMED, INCONCLUSIVE, Verdict

# 从 JSON 文本中提取资源标识的字段名与形态
_ID_FIELD = re.compile(
    r'"(?:id|_id|review_?id|task_?id|uid|userId|user_id|record_?id)"\s*:\s*"?'
    r'([0-9a-zA-Z_-]{1,64})"?')
# 占位段:纯数字、{id} 形态、example 之类
_PLACEHOLDER = re.compile(r"^(\d{1,6}|\{[^}]{1,20}\}|example|sample|0|1)$")

_NOCACHE = {"Cache-Control": "no-cache", "Pragma": "no-cache"}


def harvest_ids(probe_results: List[ProbeResult], verdicts: List[Verdict]) -> List[str]:
    """从所有快照文本里回收真实资源 ID(去重,保持出现顺序)。"""
    ids: List[str] = []
    seen = set()

    def scan(text: Optional[str]):
        if not text:
            return
        for m in _ID_FIELD.finditer(text):
            v = m.group(1)
            if v in seen:
                continue
            # 排除明显的非标识(纯布尔/短数字0/1)
            if v in ("0", "1", "true", "false", "null"):
                continue
            seen.add(v)
            ids.append(v)

    for p in probe_results:
        for snap in (p.authed, p.anon):
            scan(getattr(snap, "body_excerpt", None) if snap else None)
    for v in verdicts:
        for snap in (v.fresh_anon, v.fresh_authed):
            scan(getattr(snap, "body_excerpt", None) if snap else None)
        scan((v.detail or {}).get("negotiated_body"))
        # 协商阶段从原始响应直接提取的ID(不受脱敏影响)
        for rid in (v.detail or {}).get("negotiated_ids", []):
            if rid not in seen and rid not in ("0", "1", "true", "false", "null"):
                seen.add(rid)
                ids.append(rid)
    return ids[:8]


def _replaceable_segment(path: str) -> Optional[int]:
    """返回路径中可替换的占位段下标(取最右侧的占位段,支持 /api/x/{id}/report 形态)。"""
    segs = [s for s in path.split("/") if s != ""]
    if len(segs) < 2:
        return None
    for i in range(len(segs) - 1, -1, -1):
        if _PLACEHOLDER.match(segs[i]):
            return i
    return None


def _substitute(path: str, seg_index: int, rid: str) -> str:
    segs = path.split("/")
    # 对齐 _replaceable_segment 的非空段下标
    nonempty = [(i, s) for i, s in enumerate(segs) if s != ""]
    real_index = nonempty[seg_index][0]
    segs[real_index] = rid
    return "/".join(segs)


class IdResolver:
    def __init__(self, cfg: ScanConfig, limiter: Optional[RateLimiter] = None,
                 switch: Optional[StopSwitch] = None):
        self.cfg = cfg
        self.limiter = limiter or RateLimiter(cfg.min_interval_ms)
        self.switch = switch or StopSwitch()

    async def retest(self, verdicts: List[Verdict],
                     probe_results: List[ProbeResult]) -> List[Verdict]:
        ids = harvest_ids(probe_results, verdicts)
        if not ids:
            return verdicts
        todo = [v for v in verdicts if v.status == INCONCLUSIVE
                and v.endpoint_id.split(" ", 1)[-1].count("/") >= 1]
        if not todo:
            return verdicts

        from .models import ResponseSnapshot
        from .safety import redact_text
        async with httpx.AsyncClient(timeout=self.cfg.timeout_s, verify=False,
                                     follow_redirects=False,
                                     headers=dict(_NOCACHE)) as client:
            for v in todo:
                path = v.endpoint_id.split(" ", 1)[1]
                idx = _replaceable_segment(path)
                if idx is None:
                    continue
                base = self.cfg.base_url.rstrip("/")
                for rid in ids[:5]:
                    url = base + _substitute(path, idx, rid)
                    await self.switch.check()
                    await self.limiter.wait()
                    try:
                        r = await client.get(url, headers=dict(self.cfg.anon_headers))
                    except (httpx.TransportError, httpx.TimeoutException):
                        continue
                    if r.status_code == 200 and len(r.content) > 0:
                        body = redact_text(r.text, 400)
                        if not body.lstrip().startswith(("<html", '{"error')):
                            v.status = CONFIRMED
                            v.reason = (f"资源ID复测成功:用真实ID {rid} 匿名读取到受保护内容"
                                        f"(HTTP 200,{len(r.content)}B)")
                            v.detail["resolved_with_id"] = rid
                            v.detail["resolved_url"] = url
                            break
        return verdicts
