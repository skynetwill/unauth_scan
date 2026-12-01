"""请求引擎:对每个接口发"带凭证/完全去凭证"两遍请求,产出脱敏快照。"""
from __future__ import annotations

import asyncio
from typing import Dict, List, Optional

import httpx

from .config import CREDENTIAL_HEADERS, ScanConfig
from .models import Endpoint, ProbeResult, ResponseSnapshot
from .safety import RateLimiter, StopSwitch, redact_text

_EXCERPT = 1500


def _strip_credentials(headers: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in CREDENTIAL_HEADERS}


_WRITE_METHODS = ("DELETE", "PUT", "PATCH", "POST")

_QUERY_CRED_KEYS = ("token", "access_token", "api_key", "apikey", "session_id",
                    "sessionid", "signature", "sig", "auth", "secret")


def strip_query_credentials(url: str) -> str:
    """匿名请求前剥离查询串中的凭证型参数(保留其余参数)。"""
    if "?" not in url:
        return url
    base, _, query = url.partition("?")
    kept = [kv for kv in query.split("&")
            if "=" in kv and kv.split("=", 1)[0].lower() not in _QUERY_CRED_KEYS]
    return base + ("?" + "&".join(kept) if kept else "")


def with_body_content_type(headers: Dict[str, str], body: Optional[str]) -> Dict[str, str]:
    """请求体类型自动识别:未显式指定 Content-Type 时,表单形按 form,JSON 形按 json。"""
    if body and not any(k.lower() == "content-type" for k in headers):
        headers = dict(headers)
        headers["Content-Type"] = ("application/json" if body.lstrip().startswith("{")
                                   else "application/x-www-form-urlencoded")
    return headers


class ProbeError(Exception):
    pass


class ProbeSession:
    """一次扫描任务的请求上下文:客户端 + 限速 + 停止开关。"""

    def __init__(self, cfg: ScanConfig, limiter: Optional[RateLimiter] = None,
                 switch: Optional[StopSwitch] = None):
        self.cfg = cfg
        self.limiter = limiter or RateLimiter(cfg.min_interval_ms)
        self.switch = switch or StopSwitch()
        self._client: Optional[httpx.AsyncClient] = None
        self._sem = asyncio.Semaphore(cfg.max_concurrency)

    async def __aenter__(self) -> "ProbeSession":
        self._client = httpx.AsyncClient(
            timeout=self.cfg.timeout_s,
            follow_redirects=False,   # 不自动跟跳:302→登录页 是判定线索,不是结果
            verify=False,             # 内网自签证书目标常见;证据以内容为准
        )
        return self

    async def __aexit__(self, *exc):
        await self._client.aclose()

    def _url(self, ep: Endpoint) -> str:
        if "://" in ep.path:               # 清单里混入绝对 URL:原样交给白名单校验拦截
            url = ep.path
        else:
            base = self.cfg.base_url.rstrip("/")
            path = ep.path if ep.path.startswith("/") else "/" + ep.path
            url = base + path
        if not self.cfg.is_host_allowed(url):
            raise ProbeError(f"目标不在白名单内,已拦截: {url}")
        return url

    async def _once(self, method: str, url: str, headers: Dict[str, str], body: Optional[str]) -> ResponseSnapshot:
        headers = with_body_content_type(headers, body)
        await self.switch.check()
        last_err = ""
        for attempt in range(self.cfg.retries + 3):
            await self.limiter.wait()
            try:
                r = await self._client.request(method, url, headers=headers, content=body)
                if r.status_code == 429 and attempt < 2:      # 目标限流:退避后重试
                    await asyncio.sleep(2.0)
                    continue
                # HTTP→HTTPS 自动切换:服务端已迁移 HTTPS 时自动升级
                if r.status_code == 400 and url.startswith("http://") and attempt < 2:
                    body_head = (r.text or "")[:200].lower()
                    if "https" in body_head and ("plain http" in body_head or "ssl" in body_head):
                        url = "https://" + url[len("http://"):]
                        self.cfg.base_url = "https://" + self.cfg.base_url[len("http://"):] \
                            if self.cfg.base_url.startswith("http://") else self.cfg.base_url
                        continue
                ctype = r.headers.get("content-type", "")
                return ResponseSnapshot(
                    status=r.status_code,
                    content_type=ctype,
                    body_len=len(r.content),
                    body_excerpt=redact_text(r.text, _EXCERPT),
                    location=r.headers.get("location", ""),
                )
            except (httpx.TransportError, httpx.TimeoutException) as e:
                last_err = f"{type(e).__name__}: {e}"
        return ResponseSnapshot(status=0, error=last_err)

    async def probe(self, ep: Endpoint) -> ProbeResult:
        """同一接口两遍请求:① 带登录凭证 ② 完全去凭证。"""
        url = self._url(ep)
        async with self._sem:
            authed, anon = await self._pair(ep, url)
            method_used = ep.method
            # 方法协商:双请求均 405 → 切换 GET/POST 重试一次
            if authed.status == 405 and anon.status == 405:
                alt = "POST" if ep.method == "GET" else "GET"
                alt_ep = Endpoint(id=ep.id, method=alt, path=ep.path,
                                  expected_access=ep.expected_access,
                                  note=ep.note, headers=ep.headers,
                                  body=ep.body or ("{}" if alt == "POST" else None))
                authed2, anon2 = await self._pair(alt_ep, url)
                if not (authed2.status == 405 and anon2.status == 405):
                    authed, anon, method_used = authed2, anon2, alt
        return ProbeResult(endpoint_id=ep.id, authed=authed, anon=anon,
                           method_used=method_used,
                           error=(authed.error or anon.error))

    async def _pair(self, ep: Endpoint, url: str):
        body = ep.body if ep.method not in ("GET", "HEAD") else None
        # 写方法匿名先行:DELETE/PUT 等有副作用,若带凭证先执行会改变资源状态,
        # 导致后续匿名请求看到 404 而误判"有防护"(BFLA 漏检根因)
        if ep.method in _WRITE_METHODS:
            anon = await self._once(
                ep.method, strip_query_credentials(url),
                headers=_strip_credentials({**self.cfg.anon_headers, **ep.headers}),
                body=body,
            )
            authed = await self._once(
                ep.method, url,
                headers={**self.cfg.auth_headers, **ep.headers},
                body=body,
            )
            return authed, anon
        authed = await self._once(
            ep.method, url,
            headers={**self.cfg.auth_headers, **ep.headers},
            body=body,
        )
        anon = await self._once(
            ep.method, strip_query_credentials(url),
            headers=_strip_credentials({**self.cfg.anon_headers, **ep.headers}),
            body=body,
        )
        return authed, anon

    async def run(self, endpoints: List[Endpoint]) -> List[ProbeResult]:
        return await asyncio.gather(*(self.probe(ep) for ep in endpoints))
