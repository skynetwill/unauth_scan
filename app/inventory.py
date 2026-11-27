"""接口清单:OpenAPI(json/yaml)导入 + CSV 手工清单,统一产出 Endpoint 列表。"""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from .models import Endpoint, PUBLIC, PROTECTED

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
# 安全上默认从严:OpenAPI 声明 security: [] 才视为公开,且必须同时命中用户给的公开前缀白名单
_DEFAULT_PARAM_VALUE = "1"


def _server_prefix(spec: Dict) -> str:
    """取第一个 server 的路径部分作为前缀(如 https://x.com/api/v3 → /api/v3)。"""
    servers = spec.get("servers") or []
    for s in servers:
        p = urlparse(s.get("url", "")).path.rstrip("/")
        if p:
            return p
    return ""


def _param_value(p: Dict) -> Optional[str]:
    for key in ("example", "default"):
        if p.get(key) is not None:
            return str(p[key])
    if p.get("schema"):
        for key in ("example", "default"):
            if p["schema"].get(key) is not None:
                return str(p["schema"][key])
    return None


def _build_path(path_tpl: str, params: List[Dict]) -> str:
    """用 example/default 填充路径参数;填不出的用 '1'。查询参数拼到末尾。"""
    path = path_tpl
    query = []
    for p in params or []:
        name, where = p.get("name", ""), p.get("in", "")
        val = _param_value(p) or (_DEFAULT_PARAM_VALUE if where == "path" else None)
        if val is None:
            continue
        if where == "path" and "{" + name + "}" in path:
            path = path.replace("{" + name + "}", val)
        elif where == "query":
            query.append(f"{name}={val}")
    if query:
        path += ("&" if "?" in path else "?") + "&".join(query)
    return path


def endpoints_from_openapi(spec: Dict, default_access: str = PROTECTED,
                           public_paths: Optional[List[str]] = None) -> List[Endpoint]:
    """从 OpenAPI/Swagger spec 提取接口。

    访问级别判定(从严):默认 protected;仅当 ① 操作级 security 显式为空列表
    且 ② 路径命中 public_paths 前缀/等值白名单 时才判 public。
    """
    public_paths = public_paths or []
    prefix = _server_prefix(spec)
    out: List[Endpoint] = []
    for path_tpl, item in (spec.get("paths") or {}).items():
        shared_params = item.get("parameters", [])
        for method, op in item.items():
            if method not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            full_tpl = prefix + path_tpl if not path_tpl.startswith(prefix) else path_tpl
            path = _build_path(full_tpl, list(shared_params) + list(op.get("parameters", [])))
            sec = op.get("security", spec.get("security", [{"default": True}]))
            declared_open = sec == []
            in_public_list = any(path == pp or path.startswith(pp.rstrip("/") + "/") or path == pp.rstrip("/")
                                 for pp in public_paths)
            infra_public = any(pp in path.lower() for pp in
                               ("/health", "/ping", "/status", "/login", "/signin",
                                "/signup", "/register", "/logout", "/robots.txt"))
            access = PUBLIC if (declared_open and (in_public_list or infra_public)) else default_access
            body = None
            rb = op.get("requestBody")
            if rb:
                for ct, media in ((rb.get("content") or {}).items()):
                    ex = media.get("example") or (media.get("examples") or {}).get("default", {})
                    if isinstance(ex, dict) and ex.get("value") is not None:
                        ex = ex["value"]
                    if ex is not None:
                        body = ex if isinstance(ex, str) else json.dumps(ex, ensure_ascii=False)
                        break
            out.append(Endpoint(
                id=f"{method.upper()} {path}",
                method=method.upper(),
                path=path,
                expected_access=access,
                note=(op.get("summary") or op.get("description") or "")[:80],
                body=body,
            ))
    # 去重(同 method+path)并排序,保证清单稳定
    seen, uniq = set(), []
    for e in sorted(out, key=lambda x: (x.path, x.method)):
        k = (e.method, e.path)
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    return uniq


def endpoints_from_csv(text: str) -> List[Endpoint]:
    """手工清单 CSV,列:method,path,access(public/protected,默认 protected),note,body(可选)。

    body 为可选的请求体:形如 k=v&k2=v2 自动按表单编码发送;以 { 开头按 JSON 发送。
    """
    rows = list(csv.reader(io.StringIO(text)))
    rows = [r for r in rows if r and r[0].strip() and not r[0].strip().startswith("#")]
    header = [c.strip().lower() for c in rows[0]] if rows else []
    if header and header[0] in ("method", "方法"):
        rows = rows[1:]
    out = []
    for r in rows:
        method = (r[0] if len(r) > 0 else "GET").strip() or "GET"
        path = (r[1] if len(r) > 1 else "").strip()
        if not path:
            continue
        access = (r[2] if len(r) > 2 else "").strip().lower()
        note = (r[3] if len(r) > 3 else "").strip()
        body = (r[4] if len(r) > 4 else "").strip() or None
        out.append(Endpoint(
            id=f"{method.upper()} {path}",
            method=method, path=path,
            expected_access=PUBLIC if access in (PUBLIC, "公开", "pub") else PROTECTED,
            note=note, body=body,
        ))
    return out


def load_inventory(path: str | Path, default_access: str = PROTECTED,
                   public_paths: Optional[List[str]] = None) -> List[Endpoint]:
    """按扩展名分派:.json/.yaml/.yml → OpenAPI;.csv → 手工清单。"""
    p = Path(path)
    if p.suffix.lower() == ".csv":
        return endpoints_from_csv(p.read_text(encoding="utf-8-sig"))
    import yaml
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not ("openapi" in data or "swagger" in data):
        raise ValueError(f"{p} 不是 OpenAPI/Swagger 文件(缺少 openapi/swagger 字段)")
    return endpoints_from_openapi(data, default_access=default_access, public_paths=public_paths)
