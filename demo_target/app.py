"""演示靶场:含 3 个已知未授权漏洞 + 4 个防护正常接口 + 1 个闪断干扰项。

用法:python demo_target/app.py [端口](默认 18080)
配合:examples/task_demo.json + demo_target/ground_truth.json 跑完整评测。
仅用于演示与回归,请勿暴露公网。
"""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LEAK_MARKER = "UNAUTH-MARK-a3f9"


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
                '<html><body>Demo Target | <a href="/api/orders">orders</a> | '
                '<a href="/api/announce">公告</a>'
                '<form method="POST" action="/api/profile"><input name="name"></form>'
                '<script src="/static/app.js"></script></body></html>', ctype="text/html")
        if p == "/static/app.js":
            return self._send(200, 'fetch("/api/debug"); apiCall("/api/leak");',
                              ctype="application/javascript")
        if p == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "paths": {
                    "/health": {"get": {"security": []}},
                    "/api/orders": {"get": {}},
                    "/api/leak": {"get": {}},
                    "/api/debug": {"get": {}},
                    "/api/profile": {"post": {}},
                    "/api/flaky": {"get": {}},
                    "/api/admin/export": {"post": {}},
                },
            }
            return self._send(200, json.dumps(spec))
        if p == "/health":
            return self._send(200, '{"status":"ok"}')
        if p == "/api/announce":                      # 语义干扰:公告匿名可看(业务公开),
            return self._send(200, json.dumps({       # 但清单误标 protected,规则会误报
                "announcements": [
                    {"id": 1, "title": "系统维护通知", "body": "周六 02:00-04:00 停机维护"},
                    {"id": 2, "title": "新功能上线", "body": "支持批量导出订单"}]},
                ensure_ascii=False))
        if p == "/api/orders":                       # 防护正常:匿名 401
            if self._authed():
                return self._send(200, '{"orders":[{"id":1,"owner":"u1"}],"page":1}')
            return self._send(401, '{"error":"unauthorized"}')
        if p == "/api/leak":                         # 漏洞1:匿名返回带标记的资料
            return self._send(200, json.dumps({"profile": {"name": "u1", "token": LEAK_MARKER}}))
        if p == "/api/debug":                        # 漏洞2:匿名可读调试日志(相似度路径)
            if self._authed():
                return self._send(200, '{"log":["user-login","config-reload"],"debug":true}')
            return self._send(200, '{"log":["user-login","config-reload"],"debug":true}')
        if p == "/api/flaky":                        # 干扰:首访 200 诱骗初筛,复查 401
            if self._authed():
                return self._send(200, '{"data":"secret-like"}')
            self.server.flaky_anon_hits = getattr(self.server, "flaky_anon_hits", 0) + 1
            if self.server.flaky_anon_hits <= 1:
                return self._send(200, '{"data":"secret-like"}')
            return self._send(401, '{"error":"unauthorized"}')
        if p == "/api/redirect":                     # 防护正常:302 跳登录
            if self._authed():
                return self._send(200, '{"data":"ok"}')
            return self._send(302, "", headers={"Location": "/login"})
        if p == "/api/fake200":                      # 防护正常:200 但登录页
            if self._authed():
                return self._send(200, '{"data":"secret"}')
            return self._send(200, "<html><body><form action='/login'><input type='password'"
                                    " name='pw'></form>Please sign in</body></html>",
                              ctype="text/html")
        return self._send(404, '{"error":"not found"}')

    def do_POST(self):
        p = self.path.split("?")[0]
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if p == "/api/profile":                      # 漏洞3:匿名也能改资料
            return self._send(200, '{"result":"updated"}')
        if p == "/api/admin/export":                 # 防护正常:匿名 403
            if self._authed():
                return self._send(200, '{"csv":"a,b,c"}')
            return self._send(403, '{"error":"forbidden"}')
        return self._send(404, '{"error":"not found"}')


def main():
    import os
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
    # 默认只绑本机;容器内通过 DEMO_HOST=0.0.0.0 放开(仅限隔离网络)
    host = os.environ.get("DEMO_HOST", "127.0.0.1")
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"demo target on http://{host}:{port}  (Ctrl+C 退出)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
