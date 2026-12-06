"""接口自动发现:① OpenAPI 文档探测 ② 同站轻量爬虫(链接/表单/JS/内联脚本) ③ webpack 映射。

只做两件事:在同源范围内发现"可能存在的接口",给出保守的 public/protected 建议;
不做任何漏洞判定。所有请求遵守全局限速与目标白名单。

爬虫兼容的真实形态(2026-12 网段实测):
- 属性无引号:<script src=./url.js>(Vue CLI 常见)
- JS 引用带查询串:<script src="/_app.config.js?v=1.0.0">
- prefetch/modulepreload 直出 chunk 清单:<link href=./js/chunk-x.js rel=prefetch>
- 内联脚本:<script>...</script> 里的接口路径
- JS 之间相互引用(入口 → 分包)一层层扩展,总预算封顶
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
MAX_JS_FILES = 100        # HTML 直出的 JS 上限(prefetch 清单可能上百个)
MAX_JS_TOTAL = 130        # JS 下载总预算(含从 JS 内容扩展出的引用)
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

# href/src 属性值:兼容双引号 / 单引号 / 无引号三种形态
_ATTR_VAL = re.compile(r"""(?:href|src)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""", re.I)
# 无 src 属性的内联脚本块
_SCRIPT_INLINE = re.compile(r"""<script(?![^>]*\ssrc\s*=)[^>]*>(.*?)</script>""", re.S | re.I)


def _attr_values(html: str):
    """产出页面里全部 href/src 的值(自动剥引号)。"""
    for m in _ATTR_VAL.finditer(html or ""):
        v = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if v:
            yield v


def _path_part(v: str) -> str:
    """去掉查询串/锚点,只留路径部分(用于扩展名判断)。"""
    return v.split("?")[0].split("#")[0]


def _mine_paths(text: str) -> set:
    """从 JS/内联脚本文本提取候选接口路径:绝对 / 开头 + url:"..." 两种形态。"""
    out = set(_PATH_IN_JS.findall(text or ""))
    for u in re.findall(r"""url:\s*["']([^"'\s]{2,70})["']""", text or ""):
        if not u.startswith(("http://", "https://", "//", "data:")):
            out.add(u)
    return out


def _norm_api_path(p: Optional[str]) -> Optional[str]:
    """接口路径清洗:补前导 /、去查询、剔静态/文件/超长/单段(前端路由)形态。"""
    if not p:
        return None
    p = p.split("?")[0].split("#")[0]
    if p.startswith("//"):                     # 协议相对地址/压缩杂音
        return None
    if not p.startswith("/"):
        if "." in p.split("/", 1)[0]:          # 域名或文件名形态
            return None
        p = "/" + p
    if ("{" in p or "<" in p) and p.count("{") >= p.count("}"):
        return None
    if p.lower().endswith(_STATIC_EXT):
        return None
    # 例外:单段 .json(如 /config.json)是真实数据端点,不算前端路由
    single_json = p.count("/") == 1 and p.lower().endswith(".json")
    if not single_json and "." in p.rsplit("/", 1)[-1]:
        return None
    if len(p) > 120 or (p.count("/") < 2 and not single_json):
        return None
    return p


def _mine_js_text(text: str):
    """返回 (接口路径集合, 同源 .js 引用集合)。"""
    js_refs = set()
    for m in re.finditer(r"""["']([^"'\s]+?\.js)["']""", text or ""):
        v = m.group(1)
        if v.startswith(("http://", "https://", "//", "data:")):
            continue
        js_refs.add(v)
    return _mine_paths(text), js_refs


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

            # ② 爬虫:首页 → 链接/表单/内联脚本/JS 文件(含相互引用扩展)
            r = await self._get(client, base + "/")
            html = r.text if (r is not None and r.status_code == 200) else ""
            crawl_hits = 0
            excluded_writes = 0
            js_urls: List[str] = []
            if html:
                base_host = urlparse(base).hostname
                # href/src 统一收集:JS 引用(含带查询串)进下载队列,其余当页面链接
                seen_js = set()
                for v in _attr_values(html):
                    if _path_part(v).lower().endswith(_JS_EXT):
                        u = urljoin(base + "/", v)
                        if urlparse(u).hostname != base_host or u in seen_js:
                            continue
                        seen_js.add(u)
                        js_urls.append(u)
                        continue
                    p = _norm_path(base + "/", v)
                    if not p:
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
                # 内联脚本:直接挖接口路径
                inline_hits = 0
                for blk in _SCRIPT_INLINE.findall(html):
                    for p0 in _mine_paths(blk):
                        p = _norm_api_path(p0)
                        if not p:
                            continue
                        if any(k in p.lower() for k in _WRITE_HINTS):
                            excluded_writes += 1
                            continue
                        key = ("GET", p)
                        if key not in seen:
                            seen[key] = Endpoint(id=f"GET {p}", method="GET", path=p,
                                                 expected_access=_guess_access(p), note="内联脚本")
                            inline_hits += 1
                if inline_hits:
                    res.sources["inline_js"] = inline_hits
                # JS 文件逐个下载挖路径;JS 里的同源 .js 引用继续入队(预算封顶)
                js_hits = 0
                fetched = 0
                queue = list(js_urls[:MAX_JS_FILES])
                js_seen = set(queue)
                while queue and fetched < MAX_JS_TOTAL:
                    ju = queue.pop(0)
                    rj = await self._get(client, ju)
                    fetched += 1
                    if rj is None or rj.status_code != 200:
                        continue
                    api_paths, js_refs = _mine_js_text(rj.text)
                    for p0 in api_paths:
                        p = _norm_api_path(p0)
                        if not p:
                            continue
                        if any(k in p.lower() for k in _WRITE_HINTS):
                            excluded_writes += 1
                            continue
                        key = ("GET", p)
                        if key not in seen:
                            seen[key] = Endpoint(id=f"GET {p}", method="GET", path=p,
                                                 expected_access=_guess_access(p), note="JS 内引用")
                            js_hits += 1
                    for ref in js_refs:
                        u = urljoin(ju, ref)
                        if urlparse(u).hostname != base_host or u in js_seen:
                            continue
                        js_seen.add(u)
                        queue.append(u)
                if js_hits:
                    res.sources["js"] = js_hits
            if crawl_hits:
                res.sources["crawl"] = crawl_hits

            # ③ webpack 运行时映射挖掘:入口 JS 提取 id:hash 候选映射,抽样实测选出真映射
            chunk_ids = {}
            chunk_prefix = "assets/js/"
            candidates = []
            for ju in js_urls[:6]:
                rj0 = await self._get(client, ju)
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
                        p = _norm_api_path(p if p.startswith("/") else "/" + p)
                        if not p:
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
