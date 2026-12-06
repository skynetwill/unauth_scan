"""独立复核(终审层):对初筛候选用全新会话重新请求,以可复现结果下结论。

判定:
- GET:全新匿名请求 → 含泄露标记 = 确认;2xx 且与全新登录态响应相似 = 确认;
      401/403/跳转/登录页 = 否决;其余 = 存疑。
- 写操作(POST/PUT/PATCH/DELETE):两次全新匿名请求均被接受(2xx 且非错误体)= 确认
  (写已生效与否的深度验证留待人工/配置配对读接口);4xx = 否决;其余 = 存疑。
所有复核请求带 no-cache 头,排除缓存干扰;凭证一律不带。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

from .config import ScanConfig
from .models import Candidate, Endpoint, ResponseSnapshot
from .safety import RateLimiter, StopSwitch, redact_text
from .screening import (SIM_THRESHOLD, _looks_like_fake200_notfound,
                        _looks_like_login_page, _looks_like_spa_fallback, similarity)

CONFIRMED, REFUTED, INCONCLUSIVE = "confirmed", "refuted", "inconclusive"
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_NOCACHE = {"Cache-Control": "no-cache", "Pragma": "no-cache"}


@dataclass
class Verdict:
    endpoint_id: str
    status: str                        # confirmed / refuted / inconclusive
    reason: str
    fresh_authed: Optional[ResponseSnapshot] = None
    fresh_anon: Optional[ResponseSnapshot] = None
    similarity: float = 0.0
    curl: str = ""                     # 任何人可独立复现的命令(匿名形态)
    stage: str = "verified"
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id, "status": self.status, "reason": self.reason,
            "similarity": round(self.similarity, 3), "curl": self.curl,
            "fresh_authed": self.fresh_authed, "fresh_anon": self.fresh_anon,
            "detail": self.detail,
        }


def _curl_for(cfg: ScanConfig, ep: Endpoint) -> str:
    url = cfg.base_url.rstrip("/") + ep.path
    parts = [f"curl -i -X {ep.method} '{url}'"]
    if ep.method in _WRITE_METHODS and ep.body:
        parts.append(f"-H 'Content-Type: application/json' --data '{ep.body}'")
    return " ".join(parts)


def _errorish(snap: ResponseSnapshot) -> bool:
    body = (snap.body_excerpt or "").strip()
    return body.startswith('{"error"') or '"error"' in body[:80]


class Verifier:
    """终审器:与初筛完全独立的新连接、新会话。"""

    def __init__(self, cfg: ScanConfig, limiter: Optional[RateLimiter] = None,
                 switch: Optional[StopSwitch] = None, index_fp: str = ""):
        self.cfg = cfg
        self.limiter = limiter or RateLimiter(cfg.min_interval_ms)
        self.switch = switch or StopSwitch()
        self.index_fp = index_fp      # 目标首页壳指纹(用于识别 SPA 路由兜底)

    async def _once(self, client: httpx.AsyncClient, method: str, url: str,
                    headers: Dict[str, str], body: Optional[str]) -> ResponseSnapshot:
        from .probe import with_body_content_type
        headers = with_body_content_type(headers, body)
        await self.switch.check()
        last_err = ""
        for _ in range(self.cfg.retries + 1):
            await self.limiter.wait()
            try:
                r = await client.request(method, url, headers=headers, content=body)
                return ResponseSnapshot(
                    status=r.status_code,
                    content_type=r.headers.get("content-type", ""),
                    body_len=len(r.content),
                    body_excerpt=redact_text(r.text, 1200),
                    location=r.headers.get("location", ""),
                )
            except (httpx.TransportError, httpx.TimeoutException) as e:
                last_err = f"{type(e).__name__}: {e}"
        return ResponseSnapshot(status=0, error=last_err)

    async def _negotiate_write(self, client, ep, url):
        """4xx 时的内容类型协商:上传接口换真实形态再试一次。"""
        NL = chr(13) + chr(10)
        import io as _io
        import zipfile as _zipfile
        buf = _io.BytesIO()
        NL = chr(10)
        code = (NL.join([
            "# unauth-scan upload probe",
            "from flask import Flask",
            "app = Flask(__name__)",
            "",
            "@app.route('/api/ping')",
            "def ping():",
            "    return 'pong'",
        ]))
        with _zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("probe.py", code)
        zip_bytes = buf.getvalue()
        variants = [("application/zip", None), ("multipart/form-data", "file")]
        nids: list = []
        import re as _re
        id_pat = _re.compile(r'"(?:id|_id|review_?id|task_?id|uid)"\s*:\s*"?'
                             r'([0-9a-zA-Z_-]{1,64})"?')
        for ctype, field in variants:
            if ctype == "application/zip":
                r, rtext = await self._raw_request(client, ep.method, url,
                                                 {**self.cfg.anon_headers,
                                                  "Content-Type": "application/zip"}, zip_bytes)
            else:
                boundary = "unauthprobe7d1f"
                part_head = ("--" + boundary + NL
                             + 'Content-Disposition: form-data; name="' + field
                             + '"; filename="p.zip"' + NL
                             + "Content-Type: application/zip" + NL + NL).encode()
                part_tail = (NL + "--" + boundary + "--" + NL).encode()
                body = part_head + zip_bytes + part_tail
                r, rtext = await self._raw_request(client, ep.method, url,
                                                 {**self.cfg.anon_headers,
                                                  "Content-Type": "multipart/form-data; boundary=" + boundary},
                                                 body)
            if r is None:
                continue
            for _m in id_pat.finditer(rtext):
                if _m.group(1) not in nids and _m.group(1) not in ("0", "1", "true", "false"):
                    nids.append(_m.group(1))
            if r.status in (401, 403):
                return "denied", "", nids, "协商形态(" + ctype + ")被拒绝(" + str(r.status) + "),原4xx确为防护"
            created = ('"id"' in (r.body_excerpt or "")
                       or '"status"' in (r.body_excerpt or "")
                       or "created" in (r.body_excerpt or "").lower())
            if r.ok and not _errorish(r) and created:
                return "accepted", r.body_excerpt, nids, "匿名上传被接受(" + ctype + ",返回任务标识,HTTP " + str(r.status) + ")"
            if r.ok and not _errorish(r):
                return "accepted", r.body_excerpt, nids, "匿名请求被业务接受(" + ctype + ",HTTP " + str(r.status) + ")"
            body_l = (r.body_excerpt or "").lower()
            valish = any(k in body_l for k in ("请选择", "请上传", "不能为空", "参数", "字段",
                                               "required", "missing", "invalid", "文件", "源码"))
            authish = any(k in body_l for k in ("token", "登录", "未授权", "unauthorized", "权限"))
            if valish and not authish:
                return "gate_missing", r.body_excerpt, nids, ("鉴权缺失实锤:匿名" + ctype
                                        + "请求已越过认证层、到达业务参数校验(HTTP "
                                        + str(r.status) + ",操作未实际执行)")
        return "unknown", "", nids, "两种上传形态均未获明确结果"

    async def _raw_request(self, client, method, url, headers, raw: bytes):
        """返回 (快照, 原始响应文本);原始文本仅供资源ID提取,不落盘。"""
        await self.switch.check()
        try:
            r = await client.request(method, url, headers=headers, content=raw)
            snap = ResponseSnapshot(
                status=r.status_code,
                content_type=r.headers.get("content-type", ""),
                body_len=len(r.content),
                body_excerpt=redact_text(r.text, 800),
                location=r.headers.get("location", ""))
            return snap, r.text or ""
        except (httpx.TransportError, httpx.TimeoutException):
            return None, ""

    async def _retry_with_body_fields(self, client, url: str, method: str, anon) -> Optional[object]:
        """从 422 响应提取必填字段名,构造合法 JSON body 重试(请求体感知)。"""
        import re as _re
        body = anon.body_excerpt or ""
        fields = []

        # 格式1: {"required": ["field1", "field2"]}
        m = _re.search(r'"required"\s*:\s*\[([^\]]+)\]', body)
        if m:
            fields = _re.findall(r'"([^"]+)"', m.group(1))

        # 格式2: FastAPI {"detail":[{"loc":["body","field"],...}]}
        if not fields:
            for lm in _re.finditer(r'"loc"\s*:\s*\[\s*"body"\s*,\s*"([^"]+)"', body):
                fields.append(lm.group(1))

        # 格式3: 纯文本 "field X is required" / "X is required"
        if not fields:
            for fm in _re.finditer(r'"(\w+)"\s+is\s+required', body):
                fields.append(fm.group(1))

        if not fields:
            return None

        # 构造合法 body(每个字段填一个类型合理的占位值)
        import json as _json
        placeholder = {}
        for f in fields[:6]:
            fl = f.lower()
            if any(k in fl for k in ("id", "num", "count", "qty", "quantity")):
                placeholder[f] = 1
            elif any(k in fl for k in ("email", "mail")):
                placeholder[f] = "probe@test.com"
            elif any(k in fl for k in ("url", "link")):
                placeholder[f] = "http://127.0.0.1/probe"
            elif fl == "password":
                placeholder[f] = "Probe123!"
            else:
                placeholder[f] = "probe"

        try:
            r = await client.request(method, url, json=placeholder,
                                     headers={"Content-Type": "application/json"})
        except (httpx.TransportError, httpx.TimeoutException):
            return None
        from .models import ResponseSnapshot as _S
        from .safety import redact_text as _rt
        return _S(status=r.status_code, content_type=r.headers.get("content-type", ""),
                  body_len=len(r.content), body_excerpt=_rt(r.text, 400),
                  location=r.headers.get("location", ""))

    async def _retry_with_missing_params(self, client, url: str, anon):
        """从 400 响应提取缺失参数名,以 ?name=1 补齐后重试(通用启发式)。"""
        import re as _re
        body = anon.body_excerpt or ""
        names = _re.findall(r'"([A-Za-z_][A-Za-z0-9_]{1,30})"\s*:', body)
        names += _re.findall(r'([A-Za-z_][A-Za-z0-9_]{1,30}) is required', body)
        names += _re.findall(r'Missing required parameter in the query string\s*$', body) or []
        m = _re.search(r'Missing required parameter in the query string', body)
        seen, uniq = set(), []
        for n in names:
            if n.lower() not in seen and n.lower() not in ("message", "errors", "status", "detail"):
                seen.add(n.lower()); uniq.append(n)
        if not uniq:
            return None
        # flask-restx 格式:{"user_id": "User ID is required ..."} → 键即参数名
        sep = "&" if "?" in url else "?"
        filled_url = url + sep + "&".join(f"{n}=1" for n in uniq[:3])
        try:
            r = await client.get(filled_url, headers=dict(_NOCACHE))
        except (httpx.TransportError, httpx.TimeoutException):
            return None
        from .models import ResponseSnapshot as _S
        from .safety import redact_text as _rt
        return _S(status=r.status_code, content_type=r.headers.get("content-type", ""),
                  body_len=len(r.content), body_excerpt=_rt(r.text, 400),
                  location=r.headers.get("location", ""))

    async def verify(self, cand: Candidate) -> Verdict:
        cfg, ep = self.cfg, cand.endpoint
        url = cfg.base_url.rstrip("/") + (ep.path if ep.path.startswith("/") else "/" + ep.path)
        body = ep.body if ep.method in _WRITE_METHODS else None
        v = Verdict(endpoint_id=ep.id, status=INCONCLUSIVE, reason="",
                    curl=_curl_for(cfg, ep))
        async with httpx.AsyncClient(timeout=cfg.timeout_s, follow_redirects=False,
                                     verify=False, headers=_NOCACHE) as client:
            anon = await self._once(client, ep.method, url, dict(cfg.anon_headers), body)
            v.fresh_anon = anon
            if anon.status == 0:
                v.reason = f"复核请求失败:{anon.error}"
                return v

            if ep.method in _WRITE_METHODS:
                # 探测阶段匿名已被接受(destructive 资源可能已被消耗)
                probe_accepted = (cand.detail or {}).get("probe_anon_status")
                if probe_accepted == 404:
                    pass
                if anon.status in (401, 403):
                    v.status, v.reason = REFUTED, f"匿名写被拒绝({anon.status})"
                elif anon.status == 404 and probe_accepted == 200:
                    v.status, v.reason = CONFIRMED, (
                        "匿名写在探测阶段已被接受(200),复核阶段资源已消耗(404一致,"
                        "destructive_applied)")
                    return v
                    v.status, v.reason = REFUTED, f"匿名写被拒绝({anon.status})"
                elif anon.ok and not _errorish(anon):
                    again = await self._once(client, ep.method, url, dict(cfg.anon_headers), body)
                    v.detail["second_anon_status"] = again.status
                    if again.ok and not _errorish(again):
                        v.status, v.reason = CONFIRMED, "匿名写请求两次均被接受(write_accepted_x2)"
                    elif ep.method == "DELETE" and again.status == 404:
                        # 破坏性语义:首次已删除资源,复测 404 与删除成功一致
                        v.status, v.reason = CONFIRMED, "匿名删除首次成功、复测404(资源已消耗,delete_applied)"
                    elif again.status in (401, 403):
                        v.status, v.reason = REFUTED, f"复测被拒绝({again.status}),初判疑为缓存/闪断"
                    else:
                        v.reason = f"复测结果不稳定({again.status})"
                else:
                    # 内容类型协商:空/JSON 探针得 4xx 时,尝试上传类接口的常见真实形态
                    # 请求体感知:422 缺参时提取必填字段名,补参重试
                    if anon.status == 422:
                        body_filled = await self._retry_with_body_fields(client, url, ep.method, anon)
                        if body_filled is not None:
                            v.detail["body_filled_status"] = body_filled.status
                            if body_filled.ok and not _errorish(body_filled):
                                v.status, v.reason = CONFIRMED, (
                                    f"匿名补参后写操作被接受(422缺参→补参→{body_filled.status},body_filled)")
                                return v
                    negotiated, nbody, nids, why = await self._negotiate_write(client, ep, url)
                    if nbody:
                        v.detail["negotiated_body"] = nbody[:400]
                    if nids:
                        v.detail["negotiated_ids"] = nids[:5]
                    if negotiated in ("accepted", "gate_missing"):
                        v.status, v.reason = CONFIRMED, why
                    elif negotiated == "denied":
                        v.status, v.reason = REFUTED, why
                    else:
                        v.reason = f"匿名写返回 {anon.status};协商未定({why})"
                return v

            # 读操作
            if cfg.leak_marker and cfg.leak_marker in (anon.body_excerpt or ""):
                v.status, v.reason = CONFIRMED, "全新匿名会话再次命中泄露标记(marker_leak)"
                return v
            if anon.status in (401, 403):
                v.status, v.reason = REFUTED, f"匿名读取被拒绝({anon.status}),初判疑为缓存/闪断"
                return v
            if anon.status == 404:
                v.reason = "资源不存在(需真实资源ID才能判定鉴权),待人工或补ID复测"
                return v
            if anon.status == 400:
                filled = await self._retry_with_missing_params(client, url, anon)
                if filled is not None:
                    v.detail["param_filled_status"] = filled.status
                    if filled.ok and not _errorish(filled) and len(filled.body_excerpt) > 20:
                        v.fresh_anon = filled
                        v.status, v.reason = CONFIRMED, (
                            "匿名自动补参后读取成功(400缺参提示→补参→200业务数据,param_filled)")
                        return v
                    v.reason = f"自动补参后仍失败(HTTP {filled.status}),待人工"
                    return v
            if anon.is_redirect:
                v.status, v.reason = REFUTED, f"匿名被跳转({anon.location or anon.status})"
                return v
            if not anon.ok or _looks_like_login_page(anon, cfg):
                v.status = REFUTED
                v.reason = "登录页" if anon.ok else f"匿名读取返回 {anon.status}"
                return v
            # SPA 首页壳兜底 / 假200报错页:匿名 200 但不是业务数据 → 否决
            if _looks_like_spa_fallback(anon, self.index_fp):
                v.status, v.reason = REFUTED, "匿名响应为 SPA 首页兜底壳(spa_fallback)"
                return v
            if _looks_like_fake200_notfound(anon):
                v.status, v.reason = REFUTED, "匿名响应为假200报错文案(fake200_notfound)"
                return v

            authed = await self._once(
                client, ep.method, url,
                {**cfg.auth_headers, **_NOCACHE, **ep.headers}, body)
            v.fresh_authed = authed
            if authed.status == 0 or not authed.ok:
                v.reason = f"登录态参照获取失败({authed.status or authed.error}),匿名 2xx 待人工"
                return v
            sim = similarity(authed.body_excerpt or "", anon.body_excerpt or "")
            v.similarity = sim
            if sim >= SIM_THRESHOLD:
                v.status, v.reason = CONFIRMED, f"匿名与登录态内容一致(相似度 {sim:.2f},fresh_session)"
            else:
                v.reason = f"匿名 2xx 但与登录态内容不同(相似度 {sim:.2f}),待人工判断"
        return v

    async def verify_all(self, candidates: List[Candidate]) -> List[Verdict]:
        import asyncio
        return list(await asyncio.gather(*(self.verify(c) for c in candidates)))
