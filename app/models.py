"""数据模型:接口 / 响应快照 / 探测结果 / 候选(全部可 JSON 序列化)。"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

PUBLIC = "public"          # 业务上允许匿名访问
PROTECTED = "protected"    # 需要登录(本系统只对这类做未授权判定)


@dataclass
class Endpoint:
    id: str                      # 稳定唯一 id(清单内唯一)
    method: str                  # GET/POST/...
    path: str                    # 以 / 开头
    expected_access: str = PROTECTED
    note: str = ""
    headers: Dict[str, str] = field(default_factory=dict)   # 该接口特有的请求头
    body: Optional[str] = None                               # POST 用的请求体

    def __post_init__(self):
        self.method = self.method.upper()
        if self.expected_access not in (PUBLIC, PROTECTED):
            raise ValueError(f"expected_access 必须是 {PUBLIC}/{PROTECTED}: {self.expected_access}")


@dataclass
class ResponseSnapshot:
    """响应快照(已脱敏)。证据链的最小单位。"""
    status: int
    content_type: str = ""
    body_len: int = 0
    body_excerpt: str = ""                  # 截断的响应体(脱敏后)
    location: str = ""                      # 3xx 跳转目标
    error: str = ""                         # 网络/超时错误

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status < 400


@dataclass
class ProbeResult:
    """一次探测 = 同一接口的两遍请求(带凭证 / 完全去凭证)。"""
    endpoint_id: str
    authed: Optional[ResponseSnapshot] = None
    anon: Optional[ResponseSnapshot] = None
    method_used: str = ""               # 方法协商后的实际方法(405 自动切换)
    error: str = ""


@dataclass
class Candidate:
    """初筛候选(不下结论,待复核)。"""
    endpoint: Endpoint
    reasons: List[str] = field(default_factory=list)   # 命中的初筛理由
    similarity: float = 0.0                            # 匿名/登录响应相似度
    stage: str = "screened"
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoint": asdict(self.endpoint),
            "reasons": self.reasons,
            "similarity": round(self.similarity, 3),
            "stage": self.stage,
            "detail": self.detail,
        }


def dumps(obj: Any) -> str:
    """统一 JSON 输出(中文不转义,便于报告阅读)。"""
    def _default(o):
        if hasattr(o, "to_dict"):
            return o.to_dict()
        return asdict(o) if hasattr(o, "__dataclass_fields__") else str(o)
    return json.dumps(obj, ensure_ascii=False, indent=2, default=_default)
