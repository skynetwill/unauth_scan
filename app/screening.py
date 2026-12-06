"""规则初筛:对 protected 接口比对"带凭证 vs 匿名"响应,筛出候选(不下结论)。

判定原则:
- 401/403、302 跳登录、"200 但内容是登录页" → 视为有防护(clear);
- 匿名 2xx 且响应与登录态高度相似,或匿名响应含预置泄露标记 → 候选(candidate);
- HTTP 200 只是线索不是结论:登录页/统一错误页都可能 200。
"""
from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import ScanConfig
from .models import Candidate, Endpoint, ProbeResult, PUBLIC, ResponseSnapshot

# 易变字段:相似度比较时忽略其值(时间戳/流水号等每次请求都变)
_VOLATILE_KEYS = {"time", "timestamp", "date", "nonce", "token", "access_token",
                  "request_id", "trace_id", "requestid", "traceid",
                  "generated_at", "updated_at", "server_time"}

SIM_THRESHOLD = 0.75          # 相似度阈值:≥ 视为"拿到了同样的东西"


def _norm_text(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def text_similarity(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, _norm_text(a), _norm_text(b)).ratio()


def _leaf_match(obj_a: Any, obj_b: Any) -> bool:
    """叶子值是否视为相等(数字精确、字符串忽略大小写与空白)。"""
    if isinstance(obj_a, bool) or isinstance(obj_b, bool):
        return obj_a is obj_b
    if isinstance(obj_a, (int, float)) and isinstance(obj_b, (int, float)):
        return abs(float(obj_a) - float(obj_b)) < 1e-9
    if isinstance(obj_a, str) and isinstance(obj_b, str):
        return _norm_text(obj_a) == _norm_text(obj_b)
    return obj_a == obj_b


def json_similarity(a: Any, b: Any) -> float:
    """结构化相似度:同为 JSON 时,按叶子值相等比例计分。"""
    if isinstance(a, dict) and isinstance(b, dict):
        keys = set(a) | set(b)
        if not keys:
            return 1.0
        total, same = 0, 0
        for k in keys:
            if k.lower() in _VOLATILE_KEYS:
                continue  # 易变字段不计
            total += 1
            if k in a and k in b:
                sub = json_similarity(a[k], b[k])
                if sub >= SIM_THRESHOLD:
                    same += 1
        return same / total if total else 1.0
    if isinstance(a, list) and isinstance(b, list):
        if not a and not b:
            return 1.0
        if not a or not b:
            return 0.0
        scores = [json_similarity(a[i], b[i]) for i in range(min(len(a), len(b)))]
        same = sum(1 for s in scores if s >= SIM_THRESHOLD)
        return same / max(len(a), len(b))
    return 1.0 if _leaf_match(a, b) else 0.0


def similarity(authed_body: str, anon_body: str) -> float:
    """综合相似度:能双双解析成 JSON 用结构比对,否则退化为文本比对。"""
    try:
        ja, jb = json.loads(authed_body), json.loads(anon_body)
        return json_similarity(ja, jb)
    except (json.JSONDecodeError, TypeError):
        return text_similarity(authed_body, anon_body)


# 应用层鉴权拒绝特征:HTTP 200 但业务码表示"未登录/无token"(常见于前后端分离系统)
# 参数/文件校验类报错特征:出现这些词且无鉴权词,说明请求已越过鉴权门到达业务校验
_VALIDATION_HINTS = ("请选择", "请上传", "不能为空", "参数错误", "参数不", "字段", "required",
                     "missing", "invalid", "文件", "上传", "上传文件", "not a valid")
_APP_AUTH_DENIED = ("token无效", "token失效", "token过期", "token缺失", "无效token",
                    "未登录", "请登录", "登录失效", "重新登录", "认证失败", "未授权",
                    "无权限", "not logged", "unauthorized", "invalid token",
                    "missing token", "token required", "please login",
                    "access denied", "身份过期")


def _looks_like_app_auth_denied(snap: ResponseSnapshot) -> bool:
    """HTTP 200 但响应体是应用层'鉴权拒绝'文案 —— 视为有防护,不算候选。"""
    if not snap.ok:
        return False
    body = (snap.body_excerpt or "").lower()
    return any(k in body for k in _APP_AUTH_DENIED)


# 假 200 报错文案:极短响应体含"不存在"类字样 → 不是业务数据
_FAKE200_NOTFOUND = ("不存在", "not found", "无此", "地址错误", "page not", "no such")


def _looks_like_spa_fallback(snap: ResponseSnapshot, index_fp: str) -> bool:
    """SPA 首页壳兜底:前端服务器对任意路径都回 index.html(HTTP 200)。"""
    if not index_fp or not snap.ok or "html" not in (snap.content_type or "").lower():
        return False
    a = (snap.body_excerpt or "").strip()
    b = index_fp.strip()
    n = min(len(a), len(b))
    if n < 100:
        return False
    return text_similarity(a[:n], b[:n]) >= 0.9


def _looks_like_fake200_notfound(snap: ResponseSnapshot) -> bool:
    """假 200:HTTP 200 但响应体是极短的'地址不存在'报错文案。"""
    if not snap.ok:
        return False
    body = (snap.body_excerpt or "").strip()
    return 0 < len(body) < 120 and any(k in body.lower() for k in _FAKE200_NOTFOUND)


def _looks_like_login_page(snap: ResponseSnapshot, cfg: ScanConfig) -> bool:
    if "html" not in (snap.content_type or "").lower():
        return False
    body = (snap.body_excerpt or "").lower()
    has_form = "<form" in body and ("password" in body or "passwd" in body)
    has_hint = any(h in body for h in cfg.login_page_hints)
    return has_form or (has_hint and snap.body_len < 4096)


@dataclass
class ScreeningResult:
    candidates: List[Candidate] = field(default_factory=list)
    cleared: List[Dict[str, Any]] = field(default_factory=list)      # 有防护/无嫌疑(留档)
    unreachable: List[Dict[str, Any]] = field(default_factory=list)  # 网络失败
    public_ok: List[str] = field(default_factory=list)               # 公开接口可达性记录


def screen(cfg: ScanConfig, endpoints: List[Endpoint],
           results: List[ProbeResult], index_fp: str = "") -> ScreeningResult:
    by_id = {e.id: e for e in endpoints}
    out = ScreeningResult()

    for pr in results:
        ep = by_id.get(pr.endpoint_id)
        if ep is None:
            continue
        authed, anon = pr.authed, pr.anon

        if ep.expected_access == PUBLIC:
            if authed and authed.ok:
                out.public_ok.append(ep.id)
            continue

        if anon is None or anon.status == 0:
            out.unreachable.append({"endpoint": ep.id, "error": (anon.error if anon else "no snapshot") or pr.error})
            continue

        # 破坏性方法(DELETE/PUT)匿名 2xx:任何成功都应视为严重信号(可能是 BFLA)
        if anon.ok and ep.method in ("DELETE", "PUT", "PATCH"):
            out.candidates.append(Candidate(
                endpoint=ep, reasons=["anon_write_2xx"], similarity=1.0,
                detail={"anon_status": anon.status, "method": ep.method,
                        "probe_anon_status": anon.status,
                        "probe_anon_body": (anon.body_excerpt or "")[:80]}))
            continue

        # 匿名响应中出现预置泄露标记:最强线索
        if cfg.leak_marker and cfg.leak_marker in (anon.body_excerpt or ""):
            out.candidates.append(Candidate(
                endpoint=ep, reasons=["marker_leak"], similarity=1.0,
                detail={"anon_status": anon.status},
            ))
            continue

        # 有防护的形态:401/403、跳转登录、200 但登录页
        if anon.status in (401, 403):
            out.cleared.append({"endpoint": ep.id, "reason": f"anon_{anon.status}"})
            continue
        if anon.is_redirect:
            out.cleared.append({"endpoint": ep.id, "reason": "redirect",
                                "detail": {"location": anon.location}})
            continue
        # 404:登录态参照同为 404 或缺失 → 无法判定(可能只是资源id不存在)
        if anon.status == 404:
            if authed is not None and authed.status != 404:
                out.cleared.append({"endpoint": ep.id, "reason": "anon_404_authed_ok"})
            else:
                out.candidates.append(Candidate(
                    endpoint=ep, reasons=["anon_404_unknown"], similarity=0.0,
                    detail={"anon_status": 404}))
            continue
        if not anon.ok:
            body = (anon.body_excerpt or "").lower()
            valish = any(k in body for k in _VALIDATION_HINTS)
            # 422 专属于校验错误,不因 '"error"' 字样误判为有防护
            if anon.status == 422:
                authish = any(k in body for k in _APP_AUTH_DENIED)
            else:
                authish = any(k in body for k in _APP_AUTH_DENIED) or '"error"' in body[:80]
            if anon.status in (400, 415, 422) and valish and not authish:
                # 疑似越过鉴权门、倒在格式/参数校验 → 候选,交复核做内容类型协商
                out.candidates.append(Candidate(
                    endpoint=ep, reasons=["anon_4xx_validation"], similarity=0.0,
                    detail={"anon_status": anon.status}))
            else:
                out.cleared.append({"endpoint": ep.id, "reason": f"anon_{anon.status}"})
            continue
        if _looks_like_login_page(anon, cfg):
            out.cleared.append({"endpoint": ep.id, "reason": "fake200_login_page"})
            continue
        if _looks_like_app_auth_denied(anon):
            out.cleared.append({"endpoint": ep.id, "reason": "app_auth_denied(HTTP200但业务层拒绝)"})
            continue
        # SPA 首页壳兜底:匿名 200 但内容就是前端首页(前端路由 fallback)→ 非业务数据
        if _looks_like_spa_fallback(anon, index_fp):
            out.cleared.append({"endpoint": ep.id, "reason": "spa_fallback(首页壳)"})
            continue
        # 假 200:极短"地址不存在"类报错文案 → 非业务数据
        if _looks_like_fake200_notfound(anon):
            out.cleared.append({"endpoint": ep.id, "reason": "fake200_notfound"})
            continue

        # 匿名 2xx 且拿到了业务内容:与登录态响应比对
        if authed is not None and authed.ok:
            sim = similarity(authed.body_excerpt or "", anon.body_excerpt or "")
            if sim >= SIM_THRESHOLD:
                out.candidates.append(Candidate(
                    endpoint=ep, reasons=["anon_2xx_similar"], similarity=sim,
                    detail={"anon_status": anon.status, "authed_status": authed.status,
                            "content_type": anon.content_type},
                ))
            else:
                out.cleared.append({"endpoint": ep.id, "reason": "anon_2xx_differs",
                                    "detail": {"similarity": round(sim, 3)}})
        else:
            # 登录态参照缺失/失败:匿名 2xx 只作弱候选,交复核与人工
            out.candidates.append(Candidate(
                endpoint=ep, reasons=["anon_2xx_no_authed_ref"], similarity=0.0,
                detail={"anon_status": anon.status, "authed_status": authed.status if authed else None},
            ))
    return out
