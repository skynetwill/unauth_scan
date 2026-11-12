"""AI 研判层:把初筛候选拼成脱敏证据包,交给 Provider 分析;未配置时自动用 Mock。"""
from __future__ import annotations

from typing import Dict, List, Optional

from .config import ScanConfig
from .models import Candidate, ProbeResult
from .providers import (AIProvider, AIVerdict, FileProvider, MockProvider,
                        OpenAICompatProvider, ProviderError)

_EXCERPT = 600


def build_evidence(cand: Candidate, probe: Optional[ProbeResult]) -> Dict:
    """构造脱敏证据包(快照在探测阶段已脱敏,这里再截断限长)。"""
    authed = probe.authed if probe else None
    anon = probe.anon if probe else None
    return {
        "endpoint_id": cand.endpoint.id,
        "method": cand.endpoint.method,
        "path": cand.endpoint.path,
        "expected_access": cand.endpoint.expected_access,   # 业务预期:需要登录
        "note": cand.endpoint.note,
        "screening_reasons": cand.reasons,
        "similarity": round(cand.similarity, 3),
        "authed_response": None if not authed else {
            "status": authed.status, "content_type": authed.content_type,
            "body_excerpt": (authed.body_excerpt or "")[:_EXCERPT],
        },
        "anon_response": None if not anon else {
            "status": anon.status, "content_type": anon.content_type,
            "location": anon.location,
            "body_excerpt": (anon.body_excerpt or "")[:_EXCERPT],
        },
    }


def get_provider(cfg: ScanConfig) -> AIProvider:
    """优先级:离线研判文件 > OpenAI 兼容 API > Mock 直通。"""
    if getattr(cfg, "ai_verdicts_file", ""):
        return FileProvider(cfg.ai_verdicts_file)
    if cfg.ai_base_url and cfg.ai_api_key and cfg.ai_model:
        return OpenAICompatProvider(cfg.ai_base_url, cfg.ai_api_key, cfg.ai_model)
    return MockProvider()


def analyze(cfg: ScanConfig, candidates: List[Candidate],
            probes: Optional[List[ProbeResult]] = None) -> Dict[str, AIVerdict]:
    """对全部候选做研判。单条失败降级为 insufficient,不阻塞流水线。"""
    probe_by_id = {p.endpoint_id: p for p in (probes or [])}
    provider = get_provider(cfg)
    out: Dict[str, AIVerdict] = {}
    for c in candidates:
        ev = build_evidence(c, probe_by_id.get(c.endpoint.id))
        try:
            out[c.endpoint.id] = provider.analyze(ev)
        except ProviderError as e:
            out[c.endpoint.id] = AIVerdict(
                c.endpoint.id, "insufficient_evidence",
                evidence=f"研判失败:{e}", provider=provider.name + ":error")
    return out


def provider_label(cfg: ScanConfig) -> str:
    if getattr(cfg, "ai_verdicts_file", ""):
        return f"离线研判注入({cfg.ai_verdicts_file})"
    if cfg.ai_base_url and cfg.ai_api_key and cfg.ai_model:
        return f"{cfg.ai_model} @ {cfg.ai_base_url}"
    return "未配置(Mock 直通)"
