"""安全控制:证据脱敏、全局限速、停止开关。"""
from __future__ import annotations

import asyncio
import re
import time
from typing import Dict

from .config import CREDENTIAL_HEADERS

# ---- 脱敏正则(顺序执行,先长后短) ----
_REDACT_PATTERNS = [
    # JWT(三段 base64url)
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), "<JWT>"),
    # Bearer / token
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1<TOKEN>"),
    # 长十六进制串(32+ 位,session/secret 常见形态)
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "<HEX>"),
    # 长_base64
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"), "<B64>"),
    # 邮箱 / 手机号
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<EMAIL>"),
    (re.compile(r"\b1[3-9]\d{9}\b"), "<PHONE>"),
    # Set-Cookie / Authorization 头值
    (re.compile(r"(?i)(set-cookie:\s*)[^;\s]+"), r"\1<COOKIE>"),
    (re.compile(r"(?i)(authorization:\s*)\S+"), r"\1<CRED>"),
]


def redact_text(text: str, max_len: int = 2000) -> str:
    """证据文本脱敏:打码凭证/敏感个人信息,并截断。"""
    if not text:
        return ""
    for pat, rep in _REDACT_PATTERNS:
        text = pat.sub(rep, text)
    return text[:max_len]


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """header 脱敏:凭证类 header 的值替换为 <REDACTED>。"""
    out = {}
    for k, v in (headers or {}).items():
        out[k] = "<REDACTED>" if k.lower() in CREDENTIAL_HEADERS else redact_text(str(v), 200)
    return out


class RateLimiter:
    """全局最小间隔限速:并发下用锁保证相邻请求间隔 ≥ min_interval_ms。"""

    def __init__(self, min_interval_ms: int = 200):
        self.min_interval = max(0, min_interval_ms) / 1000.0
        self._lock = asyncio.Lock()
        self._last = 0.0
        self.total_waited = 0.0

    async def wait(self) -> None:
        if self.min_interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            delta = self._last + self.min_interval - now
            if delta > 0:
                self.total_waited += delta
                await asyncio.sleep(delta)
            self._last = time.monotonic()


class StopSwitch:
    """全局停止开关:置位后所有请求循环退出。"""

    def __init__(self):
        self._event = asyncio.Event()

    def stop(self) -> None:
        self._event.set()

    @property
    def stopped(self) -> bool:
        return self._event.is_set()

    async def check(self) -> None:
        if self.stopped:
            raise asyncio.CancelledError("stopped by switch")
