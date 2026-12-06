"""分析单个 JS 文件里的接口调用形态(用于发现层盲区诊断)。"""
import re
import sys
import warnings

import httpx

warnings.filterwarnings("ignore")
url = sys.argv[1]
r = httpx.get(url, timeout=10, verify=False)
t = r.text
print("JS大小:", len(t))
print("url:模式:", re.findall(r'url:\s*["\']([^"\']{2,50})["\']', t)[:10])
print("模板串(反引号路径):", re.findall(r"`(\.{0,2}/[A-Za-z][^`]{2,50})`", t)[:10])
print("fetch/axios调用:", re.findall(r'(?:fetch|\.get|\.post|\.put)\(\s*["\']([^"\']{3,60})["\']', t)[:15])
print("含/api字符串:", re.findall(r'["\']([^"\']*/api[^"\']{0,40})["\']', t)[:10])
print("双段路径字符串:", re.findall(r'["\'](/(?!assets/|src/|node_)[A-Za-z][A-Za-z0-9_-]*/[A-Za-z0-9_/-]{2,40})["\']', t)[:20])
