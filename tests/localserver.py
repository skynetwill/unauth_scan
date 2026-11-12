"""本地测试靶标:含已知未授权漏洞与干扰项的迷你 HTTP 服务(仅用于测试,勿部署)。"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LEAK_MARKER = "UNAUTH-MARK-a3f9"


def make_handler():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body, ctype="application/json", headers=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _authed(self):
            return "session=valid" in (self.headers.get("Cookie") or "")

        def do_GET(self):
            p = self.path.split("?")[0]
            if p == "/":
                return self._send(200,
                    '<html><body><a href="/api/orders">orders</a> | <a href="/health">health</a>'
                    '<form method="POST" action="/api/profile"><input name="name"></form>'
                    '<script src="/static/app.js"></script></body></html>', ctype="text/html")
            if p == "/static/app.js":
                return self._send(200,
                    'fetch("/api/debug"); doSomething("/api/orders");'
                    't.u=function(e){return"assets/js/"+e+"."+{5:"aaaa1111",6:"bbbb2222",7:"cccc3333"}[e]+".js"}',
                    ctype="application/javascript")
            if p == "/assets/js/5.aaaa1111.js":
                return self._send(200, 'get("/shdecs/company/all"); '
                                  'post("/shdecs/company/create"); '
                                  'route("/company-add");',
                                  ctype="application/javascript")
            if p == "/api/onlypost":
                return self._send(405, 'Method Not Allowed', headers={"Allow": "POST"})
            if p == "/api/items/9":                 # 资源不存在:登录与否都 404,无法判定
                return self._send(404, '{"error":"not found"}')
            if p == "/api/tasks/1":                  # 占位ID 404;真实ID=7 匿名可读(漏洞)
                return self._send(404, '{"error":"not found"}')
            if p == "/api/tasks/7":
                return self._send(200, '{"task_id":"t7","secret":"internal-data"}')
            if p == "/static/app.js.map":            # source map 暴露夹具
                return self._send(200, '{"version":3,"sources":["src/app.vue"]}',
                                  ctype="application/json")
            if p == "/openapi.json":
                spec = {
                    "openapi": "3.0.0",
                    "paths": {
                        "/health": {"get": {"security": []}},
                        "/api/orders": {"get": {}},
                        "/api/leak": {"get": {}},
                        "/api/profile": {"post": {}},
                        "/api/admin/export": {"post": {}},
                    },
                }
                return self._send(200, json.dumps(spec))
            if p == "/health":
                return self._send(200, '{"status":"ok"}')
            if p == "/api/flaky":  # 闪断:首次匿名 200(诱骗初筛),此后匿名一律 401(复核应否决)
                if self._authed():
                    return self._send(200, '{"data":"secret-like"}')
                self.server.flaky_anon_hits = getattr(self.server, "flaky_anon_hits", 0) + 1
                if self.server.flaky_anon_hits <= 1:
                    return self._send(200, '{"data":"secret-like"}')
                return self._send(401, '{"error":"unauthorized"}')
            if p == "/api/orders":
                if self._authed():
                    return self._send(200, '{"orders":[{"id":7,"owner":"u1"}],"page":1}')
                return self._send(401, '{"error":"unauthorized"}')
            if p == "/api/leak":   # 漏洞:无认证也返回同样数据,且含标记
                body = json.dumps({"profile": {"name": "u1", "token": LEAK_MARKER}})
                return self._send(200, body)
            if p == "/api/redirect":  # 干扰:302 跳登录
                if self._authed():
                    return self._send(200, '{"data":"ok"}')
                return self._send(302, "", headers={"Location": "/login"})
            if p == "/api/fake200":  # 干扰:200 但内容是登录页
                if self._authed():
                    return self._send(200, '{"data":"secret"}')
                return self._send(200, "<html><body><form action='/login'><input type='password'"
                                        " name='pw'></form>Please sign in</body></html>",
                                  ctype="text/html")
            return self._send(404, '{"error":"not found"}')

        def do_POST(self):
            p = self.path.split("?")[0]
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            if p == "/api/onlypost":  # GET 405;POST 有防护(匿名 401)
                if self._authed():
                    return self._send(200, '{"data":"ok"}')
                return self._send(401, '{"error":"unauthorized"}')
            if p == "/api/reviews/upload":          # 漏洞:匿名上传即可创建任务
                ctype = self.headers.get("Content-Type", "")
                if ctype.startswith("application/zip") and length >= 4:
                    return self._send(200, '{"id":"task123","status":"running"}')
                return self._send(415, '{"detail":"请选择本地文件夹或 ZIP 源码压缩包"}')
            if p == "/api/profile":  # 漏洞:匿名也能改
                return self._send(200, '{"result":"updated"}')
            if p == "/api/admin/export":  # 正确防护:匿名 403
                if self._authed():
                    return self._send(200, '{"csv":"a,b,c"}')
                return self._send(403, '{"error":"forbidden"}')
            return self._send(404, '{"error":"not found"}')

    return Handler


class LocalTarget:
    """pytest fixture 用:后台线程跑靶标,with 语法自动清理。"""

    def __init__(self, host="127.0.0.1", port=0):
        self._srv = ThreadingHTTPServer((host, port), make_handler())
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def base_url(self):
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()
        return False
