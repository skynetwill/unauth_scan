"""扫描任务配置:目标白名单、凭证、限速、AI Provider 参数(AI 默认留空 → Mock)。"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

# 凭证类 header 的标准名:匿名请求必须全部剥离
CREDENTIAL_HEADERS = {
    "cookie", "authorization", "x-api-key", "api-key", "x-auth-token",
    "x-access-token", "access-token", "x-session-id", "proxy-authorization",
}


@dataclass
class ScanConfig:
    base_url: str
    # 目标白名单:主机的全名或后缀(如 example.com 允许 api.example.com);空 = 只允许 base_url 的主机
    allowed_hosts: List[str] = field(default_factory=list)
    # 登录态凭证:以 header 形式提供(Cookie / Authorization 等)
    auth_headers: Dict[str, str] = field(default_factory=dict)
    # 匿名请求附加 header(一般留空;某些网关需要 X-Requested-With 之类才进业务逻辑)
    anon_headers: Dict[str, str] = field(default_factory=dict)
    # 限速与稳健性
    min_interval_ms: int = 200          # 相邻请求最小间隔(全局限速)
    timeout_s: float = 15.0
    retries: int = 1
    max_concurrency: int = 4
    # 预置测试数据标记:匿名响应中出现即判定泄露(强证据)
    leak_marker: Optional[str] = None
    # AI Provider(留空 → Mock 直通;ai_verdicts_file 优先级最高,注入离线研判)
    ai_base_url: str = ""
    ai_api_key: str = ""
    ai_model: str = ""
    ai_verdicts_file: str = ""
    # 登录页指纹关键词(用于排除"HTTP 200 但其实是登录页"的干扰)
    login_page_hints: List[str] = field(
        default_factory=lambda: ["login", "sign in", "signin", "登录", "password", "passwd"]
    )

    @property
    def host(self) -> str:
        from urllib.parse import urlparse
        return urlparse(self.base_url).hostname or ""

    def is_host_allowed(self, url: str) -> bool:
        """白名单校验:请求 URL 的主机必须在允许列表内。"""
        from urllib.parse import urlparse
        host = (urlparse(url).hostname or "").lower()
        if not host:
            return False
        if host == self.host:
            return True
        return any(host == a or host.endswith("." + a) for a in self.allowed_hosts)

    @classmethod
    def load(cls, path: str | Path) -> "ScanConfig":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(**data)
