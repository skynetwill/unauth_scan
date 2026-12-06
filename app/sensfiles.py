"""敏感文件探测:source map / .git / .env / 备份文件等匿名可读的信息泄露。

黑盒 API 检测只测接口;这里补上"文件层暴露"——例如前端 JS 的 source map
会把完整前端源码(含注释与接口)还原给任何人。发现即报告,不做任何写入。
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

import httpx

from .config import ScanConfig
from .safety import RateLimiter, StopSwitch, redact_text

# 常见敏感文件(相对目标根)
COMMON_SENSITIVE = [
    "/.git/HEAD",
    "/.env",
    "/server.env",
    "/config.yml",
    "/backup.zip",
    "/db.sql",
    "/dump.sql",
    "/.DS_Store",
]

# 明显是 HTML 页面(站点的 200 兜底页)则不算文件泄露
_HTML_HEAD = ("<html", "<!doctype", "<!DOCTYPE")


class SensitiveFileChecker:
    def __init__(self, cfg: ScanConfig, limiter: Optional[RateLimiter] = None,
                 switch: Optional[StopSwitch] = None):
        self.cfg = cfg
        self.limiter = limiter or RateLimiter(cfg.min_interval_ms)
        self.switch = switch or StopSwitch()

    async def check(self) -> List[Dict]:
        from urllib.parse import urljoin
        base = self.cfg.base_url.rstrip("/")
        candidates: List[str] = []

        # ① 首页引用的每个 JS 追加 .map(source map)
        # ② webpack chunk 分包的 .map(通过 chunk 映射发现)
        async with httpx.AsyncClient(timeout=self.cfg.timeout_s, verify=False,
                                     follow_redirects=False) as client:
            index = await self._get(client, base + "/")
            if index is not None and index.status_code == 200:
                for ju in re.findall(r'src="([^"]+\.js)"', index.text):
                    if ju.startswith(("http://", "https://", "//")):
                        continue
                    candidates.append(ju + ".map")

                # ②-2 从 app.js/main.js 中提取 webpack chunk 映射,为每个 chunk 也查 .map
                import re as _re
                for main_js in re.findall(r'src="([^"]+(?:app|main|index)[^"]*\.js)"', index.text):
                    if main_js.startswith(("http://", "https://", "//")):
                        continue
                    rj = await self._get(client, urljoin(base + "/", main_js))
                    if rj is None or rj.status_code != 200:
                        continue
                    # 提取 chunk 映射(id:hash)
                    pm = _re.search(r'return"([^"]*)"\+e\+"\."', rj.text)
                    prefix = pm.group(1) if pm else "assets/js/"
                    for bm in _re.finditer(r'\{((?:\d{1,4}:"[0-9a-f]{6,16}",?){2,})\}', rj.text):
                        pairs = dict(_re.findall(r'(\d{1,4}):"([0-9a-f]{6,16})"', bm.group(1)))
                        for cid, ch in list(pairs.items())[:30]:
                            candidates.append(f"{prefix}{cid}.{ch}.js.map")

            # ③ 固定清单
            candidates.extend(COMMON_SENSITIVE)

            findings: List[Dict] = []
            for path in candidates:
                if len(findings) >= 10:
                    break
                norm = path if path.startswith("/") else "/" + path
                r = await self._get(client, urljoin(base + "/", norm))
                if r is None or r.status_code != 200 or len(r.content) < 8:
                    continue
                head = r.text[:64].lstrip().lower()
                if head.startswith(_HTML_HEAD):
                    continue          # SPA 兜底页,不是文件
                # 假200:极短"地址不存在"报错文案(云食堂模式)不是文件
                body = (r.text or "").strip()
                if 0 < len(body) < 120 and any(
                        k in body.lower() for k in ("不存在", "not found", "无此", "no such")):
                    continue
                if r.headers.get("content-type", "").startswith("text/html") \
                        and not path.endswith((".map", ".env", ".yml")):
                    continue
                findings.append({
                    "path": norm,
                    "size": len(r.content),
                    "content_type": r.headers.get("content-type", ""),
                    "excerpt": redact_text(r.text[:120], 120),
                    "reason": ("source map 暴露(可还原前端完整源码)" if path.endswith(".map")
                               else "敏感文件匿名可读"),
                })
            return findings

    async def _get(self, client: httpx.AsyncClient, url: str) -> Optional[httpx.Response]:
        await self.switch.check()
        await self.limiter.wait()
        if not self.cfg.is_host_allowed(url):
            return None
        try:
            return await client.get(url)
        except (httpx.TransportError, httpx.TimeoutException):
            return None
