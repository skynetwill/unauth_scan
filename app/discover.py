"""接口自动发现:① OpenAPI 文档探测 ② 同站轻量爬虫(链接/表单/JS路径/sitemap)。

只做两件事:在同源范围内发现"可能存在的接口",给出保守的 public/protected 建议;
不做任何漏洞判定。所有请求遵守全局限速与目标白名单。
"""
from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from .config import ScanConfig
from .inventory import endpoints_from_openapi
from .models import Endpoint, PUBLIC, PROTECTED
from .safety import RateLimiter, StopSwitch

# 常见 OpenAPI/Swagger 文档位置
OPENAPI_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/swagger/v1/swagger.json",
    "/api/swagger.json", "/api/openapi.json", "/docs/openapi.json",
    "/api-docs/swagger.json", "/swagger.yaml", "/openapi.yaml",
]

# 爬虫范围
MAX_PAGES = 15
MAX_JS_FILES = 6
MAX_JS_CHUNKS = 60
# 疑似写操作:自动生成的清单默认剔除(不对陌生系统发送写请求)
_WRITE_HINTS = ("create", "delete", "update", "add", "modify", "move", "rename",
                "change", "calc", "export", "upload", "import", "batch", "remove",
                "save", "submit", "reset", "login", "logout", "register")

# 明确的基础设施/公开路径(自动判 public 的白名单,从保守原则出发)
_PUBLIC_HINTS = ("login", "signin", "signup", "register", "logout", "health", "ping",
                 "status", "robots.txt", "favicon", "static", "assets", "docs",
                 "swagger", "openapi")
_STATIC_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff",
               ".woff2", ".ttf", ".map", ".mp4", ".webp")
_JS_EXT = ".js"

_PATH_IN_JS = re.compile(r"""["'](/[A-Za-z0-9_\-./{}$:\[\]<>]{2,100})["']""")


@dataclass
class DiscoveryResult:
    endpoints: List[Endpoint] = field(default_factory=list)
    sources: dict = field(default_factory=dict)   # 来源统计
    openapi_found: bool = False
    excluded_writes: int = 0
    errors: List[str] = field(default_factory=list)

    def to_csv(self) -> str:
        lines = ["# 自动发现的接口清单(请检查:无需登录的行把 protected 改为 public,删掉不想测的行)"]
        for e in self.endpoints:
            lines.append(f"{e.method},{e.path},{e.expected_access},{e.note or ''}")
        return "\n".join(lines) + "\n"


def _norm_path(base_url: str, href: str) -> Optional[str]:
    """把页面里的相对/绝对引用变成同源路径;跨域或静态资源返回 None。"""
    if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    url = urljoin(base_url, href)
    p = urlparse(url)
    if p.hostname != urlparse(base_url).hostname or p.scheme not in ("http", "https"):
        return None
    path = p.path or "/"
    if path.lower().endswith(_STATIC_EXT):
        return None
    if len(path) > 120 or "?" in path:
        path = path.split("?")[0]
    return path or "/"


def _guess_access(path: str) -> str:
    low = path.lower()
    if low == "/" or any(h in low for h in _PUBLIC_HINTS):
        return PUBLIC
    return PROTECTED


class Discoverer:
    def __init__(self, cfg: ScanConfig, limiter: Optional[RateLimiter] = None,
                 switch: Optional[StopSwitch] = None):
        self.cfg = cfg
        self.limiter = limiter or RateLimiter(min(cfg.min_interval_ms, 200))
        self.switch = switch or StopSwitch()

    async def _get(self, client: httpx.AsyncClient, url: str,
                   redirect_budget: int = 3) -> Optional[httpx.Response]:
        for _ in range(redirect_budget + 1):
            await self.switch.check()
            await self.limiter.wait()
            if not self.cfg.is_host_allowed(url):
                return None
            try:
                r = await client.get(url)
            except (httpx.TransportError, httpx.TimeoutException):
                return None
            if r.is_redirect and redirect_budget > 0:
                loc = urljoin(url, r.headers.get("location", ""))
                if urlparse(loc).hostname != urlparse(url).hostname:
                    return None
                url, redirect_budget = loc, redirect_budget - 1
                continue
            return r
        return None

    async def discover(self) -> DiscoveryResult:
        res = DiscoveryResult()
        seen: dict = {}          # (method, path) -> Endpoint
        base = self.cfg.base_url.rstrip("/")

        async with httpx.AsyncClient(timeout=self.cfg.timeout_s, verify=False,
                                     follow_redirects=False) as client:
            # ① OpenAPI 文档探测
            for spec_path in OPENAPI_PATHS:
                r = await self._get(client, base + spec_path)
                if r is None or r.status_code != 200:
                    continue
                try:
                    text = r.text
                    data = json.loads(text) if text.lstrip().startswith("{") else None
                    if data is None:
                        import yaml
                        data = yaml.safe_load(text)
                    if not (isinstance(data, dict) and ("openapi" in data or "swagger" in data)):
                        continue
                    eps = endpoints_from_openapi(data)
                except Exception:
                    continue
                res.openapi_found = True
                res.sources[f"openapi:{spec_path}"] = len(eps)
                for e in eps:
                    seen.setdefault((e.method, e.path), e)
                break

            # ② 爬虫:首页 → 链接/表单/JS;robots/sitemap
            r = await self._get(client, base + "/")
            html = r.text if (r is not None and r.status_code == 200) else ""
            crawl_hits = 0
            js_urls = []
            if html:
                for href in re.findall(r'href=["\']([^"\']+)["\']', html) + \
                              re.findall(r'action=["\']([^"\']+)["\']', html):
                    p = _norm_path(base + "/", href)
                    if not p:
                        continue
                    if p.lower().endswith(_JS_EXT):
                        continue
                    seen.setdefault(("GET", p), Endpoint(
                        id=f"GET {p}", method="GET", path=p,
                        expected_access=_guess_access(p), note="页面链接"))
                    crawl_hits += 1
                # 表单(带 method=POST 的 action 记为 POST)
                for m in re.finditer(
                        r'<form[^>]*method=["\']?(?i:post)["\']?[^>]*action=["\']([^"\']+)["\']', html):
                    p = _norm_path(base + "/", m.group(1))
                    if p:
                        seen[("POST", p)] = Endpoint(
                            id=f"POST {p}", method="POST", path=p,
                            expected_access=_guess_access(p), note="页面表单")
                        crawl_hits += 1
                # JS 文件里的接口路径
                js_urls = [u for u in re.findall(r'src=["\']([^"\']+\.js)["\']', html)][:MAX_JS_FILES]
                js_hits = 0
                for ju in js_urls:
                    full = urljoin(base + "/", ju)
                    rj = await self._get(client, full)
                    if rj is None or rj.status_code != 200:
                        continue
                    for mm in _PATH_IN_JS.finditer(rj.text):
                        p = mm.group(1)
                        if p.lower().endswith(_STATIC_EXT) or "." in p.rsplit("/", 1)[-1]:
                            continue
                        p = p.split("?")[0]
                        if ("{" in p or "<" in p) and p.count("{") >= p.count("}"):
                            continue
                        if p.count("/") < 2:            # 单段多为前端路由
                            continue
                        if any(k in p.lower() for k in _WRITE_HINTS):
                            excluded_writes += 1
                            continue
                        key = ("GET", p)
                        if key not in seen:
                            seen[key] = Endpoint(id=f"GET {p}", method="GET", path=p,
                                                 expected_access=_guess_access(p), note="JS 内引用")
                            js_hits += 1
                if js_hits:
                    res.sources["js"] = js_hits
            if crawl_hits:
                res.sources["crawl"] = crawl_hits

            # ③ webpack 分包挖掘:各 JS 提取 id:hash 候选映射,抽样实测选出真映射
            chunk_ids = {}
            chunk_prefix = "assets/js/"
            candidates = []
            for ju in js_urls:
                rj0 = await self._get(client, urljoin(base + "/", ju))
                if rj0 is None or rj0.status_code != 200:
                    continue
                pm = re.search(r'return"([^"]*)"\+e\+"\."', rj0.text)
                prefix = pm.group(1) if pm else "assets/js/"
                # 按花括号块拆分映射(JS表与CSS表是两个独立块,整文件findall会互相覆盖)
                for bm in re.finditer(r'\{((?:\d{1,4}:"[0-9a-f]{6,16}",?)+)\}', rj0.text):
                    pairs = dict(re.findall(r'(\d{1,4}):"([0-9a-f]{6,16})"', bm.group(1)))
                    if len(pairs) >= 2:
                        candidates.append((prefix, pairs))
            for prefix, pairs in candidates:
                # 抽 2 个映射文件实测:能下到 200 的才是真映射(vendors 里常有干扰映射)
                okc = 0
                for cid, ch in list(pairs.items())[:2]:
                    rs = await self._get(client, urljoin(base + "/", f"{prefix}{cid}.{ch}.js"))
                    if rs is not None and rs.status_code == 200:
                        okc += 1
                if okc and len(pairs) > len(chunk_ids):
                    chunk_ids, chunk_prefix = pairs, prefix
            excluded_writes = 0
            if chunk_ids:
                chunk_hits = 0
                for cid, ch in list(chunk_ids.items())[:MAX_JS_CHUNKS]:
                    cu = urljoin(base + "/", f"{chunk_prefix}{cid}.{ch}.js")
                    rc = await self._get(client, cu)
                    if rc is None or rc.status_code != 200:
                        continue
                    found = set(_PATH_IN_JS.findall(rc.text))
                    found |= set(re.findall(r'url:"([^"]{2,70})"', rc.text))
                    for p in found:
                        p = (p if p.startswith("/") else "/" + p).split("?")[0]
                        if p.lower().endswith(_STATIC_EXT) or len(p) > 120:
                            continue
                        # 单段路径多为前端路由;只保留多段业务路径
                        if p.count("/") < 2:
                            continue
                        if any(k in p.lower() for k in _WRITE_HINTS):
                            excluded_writes += 1
                            continue
                        seen.setdefault(("GET", p), Endpoint(
                            id=f"GET {p}", method="GET", path=p,
                            expected_access=_guess_access(p), note="webpack分包"))
                        chunk_hits += 1
                if chunk_hits or excluded_writes:
                    res.sources["webpack_chunks"] = chunk_hits

            # robots / sitemap
            rb = await self._get(client, base + "/robots.txt")
            if rb is not None and rb.status_code == 200:
                n = 0
                for line in rb.text.splitlines():
                    m = re.match(r"(?i)disallow:\s*(\S+)", line)
                    if m and m.group(1) not in ("/", "*"):
                        p = _norm_path(base + "/", m.group(1))
                        if p:
                            seen.setdefault(("GET", p), Endpoint(
                                id=f"GET {p}", method="GET", path=p,
                                expected_access=_guess_access(p), note="robots.txt"))
                            n += 1
                if n:
                    res.sources["robots"] = n

        res.excluded_writes = excluded_writes
        res.endpoints = sorted(seen.values(), key=lambda e: (e.path, e.method))[:200]
        return res


async def discover(base_url: str, min_interval_ms: int = 100,
                   allowed_hosts: Optional[List[str]] = None) -> DiscoveryResult:
    cfg = ScanConfig(base_url=base_url, min_interval_ms=min_interval_ms,
                     allowed_hosts=allowed_hosts or [])
    return await Discoverer(cfg).discover()
