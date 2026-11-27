"""SARIF 2.1.0 输出:把扫描结果转成 GitHub Code Scanning / CI 兼容格式。

对接方式:
- GitHub Actions:扫描后 `actions/upload-artifact` 上传 report.sarif,
  或用 `github/codeql-action/upload-sarif` 导入 Security 标签页;
- 本地:任何 SARIF 查看器(如 VS Code SARIF Viewer)直接打开。

规则编号:
- UA001  未授权接口访问(CWE-306)        confirmed → error
- UA002  敏感文件匿名可读(CWE-538)      发现即 error
存疑(inconclusive)以 warning 一并上报,供人工复核,不作为硬失败。
"""
from __future__ import annotations

import hashlib
from typing import Dict, List, Optional

from .config import ScanConfig
from .models import Endpoint
from .screening import ScreeningResult
from .verifier import CONFIRMED, INCONCLUSIVE, Verdict

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = ("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
                "master/Schemata/sarif-schema-2.1.0.json")
TOOL_NAME = "unauth_scan"
TOOL_INFO_URI = "https://github.com/skynetwill/unauth_scan"

RULE_UA001 = "UA001"
RULE_UA002 = "UA002"

_RULES = [
    {
        "id": RULE_UA001,
        "name": "MissingAuthentication",
        "shortDescription": {"text": "Protected endpoint is accessible without authentication (CWE-306)"},
        "properties": {"tags": ["security", "authentication", "OWASP-API1-2023", "CWE-306"],
                       "precision": "high"},
    },
    {
        "id": RULE_UA002,
        "name": "SensitiveFileExposure",
        "shortDescription": {"text": "Sensitive file is anonymously readable (CWE-538)"},
        "properties": {"tags": ["security", "exposure", "CWE-538"], "precision": "high"},
    },
]


def _fingerprint(method: str, path: str) -> str:
    """稳定指纹:同一接口跨次扫描去重,避免 CI 每次 diff 刷屏。"""
    return hashlib.sha256(f"{method} {path}".encode("utf-8")).hexdigest()[:16]


def build_sarif(cfg: ScanConfig, endpoints: List[Endpoint], sr: ScreeningResult,
                verdicts: List[Verdict],
                sensitive_files: Optional[List] = None) -> Dict:
    """构造 SARIF 字典(dicts 可直接 json.dumps)。"""
    ep_by_id = {e.id: e for e in endpoints}
    base = cfg.base_url.rstrip("/")
    results: List[Dict] = []

    for v in verdicts:
        if v.status not in (CONFIRMED, INCONCLUSIVE):
            continue
        ep = ep_by_id.get(v.endpoint_id)
        method = ep.method if ep else "GET"
        path = ep.path if ep else "/" + v.endpoint_id
        is_confirmed = v.status == CONFIRMED
        msg = (f"未授权访问确认:{method} {path} — {v.reason}" if is_confirmed
               else f"存疑待人工复核:{method} {path} — {v.reason}")
        if v.curl:
            msg += f" | 复现: {v.curl}"
        r = {
            "ruleId": RULE_UA001,
            "level": "error" if is_confirmed else "warning",
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "location": {"uri": f"{base}{path}"},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [{"name": v.endpoint_id, "kind": "endpoint"}],
            }],
            "fingerprints": {"endpoint/v1": _fingerprint(method, path)},
            "partialFingerprints": {"unauthScan/endpoint": f"{method} {path}"},
            "properties": {"verified": is_confirmed, "curl": v.curl,
                           "similarity": round(v.similarity, 3)},
        }
        if is_confirmed:
            r["level"] = "error"
        results.append(r)

    for f in (sensitive_files or []):
        path = f.get("path", "/")
        msg = f"敏感文件匿名可读:{path}({f.get('reason', '')}, {f.get('size', 0)}B)"
        results.append({
            "ruleId": RULE_UA002,
            "level": "error",
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "location": {"uri": f"{base}{path}"},
                    "region": {"startLine": 1},
                },
            }],
            "fingerprints": {"sensfile/v1": _fingerprint("GET", path)},
            "partialFingerprints": {"unauthScan/sensfile": path},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": "1.0.0",
                    "informationUri": TOOL_INFO_URI,
                    "rules": _RULES,
                }
            },
            "originalUriBaseIds": {"ROOT": {"uri": base + "/"}},
            "results": results,
        }],
    }


def dumps_sarif(sarif: Dict) -> str:
    import json
    return json.dumps(sarif, ensure_ascii=False, indent=2)
