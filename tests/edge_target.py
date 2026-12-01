"""定向边界测试靶场:覆盖三个已知检测边界的最小实现。

场景A:API Key 认证(X-API-Key header)
场景B:500 + error.nologin(威海 epxing 模式)
场景C:需合法 JSON body 才能到达业务层的 POST 接口
"""
import hashlib
import hmac
import json
import time
from flask import Flask, request, jsonify

app = Flask("edge")

# ═══ 场景A:API Key 认证 ═══
VALID_API_KEY = "sk-edge-test-12345"

@app.route("/api/v1/data/public")
def data_public():
    return jsonify({"data": "public info"})

@app.route("/api/v1/data/protected")
def data_protected():
    key = request.headers.get("X-API-Key", "")
    if key != VALID_API_KEY:
        return jsonify({"error": "invalid api key"}), 401
    return jsonify({"data": "secret business data", "api_key_valid": True})

@app.route("/api/v1/data/admin")
def data_admin():
    key = request.headers.get("X-API-Key", "")
    if key != VALID_API_KEY:
        return jsonify({"error": "invalid api key"}), 401
    if not request.headers.get("X-Admin-Flag"):
        return jsonify({"error": "admin required"}), 403
    return jsonify({"admin_data": "super secret", "all_users": ["alice", "bob"]})

# ═══ 场景B:500 + error.nologin(威海模式) ═══
JWT_SECRET = "edge_test_jwt_secret_2026"

@app.route("/api/v1/config")
def config_endpoint():
    """漏洞:匿名可读系统配置(含 JWT_SECRET)"""
    return jsonify({"code": "0", "data": {"SECRET": JWT_SECRET, "app": "edge-test"}})

@app.route("/api/v1/logs")
def logs_endpoint():
    """需要token;匿名返回 500 + error.nologin"""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:]
        if _validate_jwt(token):
            return jsonify({"code": "0", "data": {"logs": [
                {"user": "alice", "action": "login"},
                {"user": "bob", "action": "export"},
            ]}})
    return jsonify({"code": "error.nologin", "msg": "用户登录过期"}), 500

@app.route("/api/v1/users/me")
def user_me():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:]
        if _validate_jwt(token):
            return jsonify({"code": "0", "data": {"name": "probe", "role": "admin"}})
    return jsonify({"code": "error.nologin", "msg": "用户登录过期"}), 500

def _validate_jwt(token):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return False
        sig_input = parts[0] + "." + parts[1]
        expected = hmac.new(JWT_SECRET.encode(), sig_input.encode(), hashlib.sha256).digest()
        import base64
        sig = base64.urlsafe_b64encode(expected).rstrip(b"=").decode()
        return parts[2] == sig
    except Exception:
        return False

# ═══ 场景C:需合法 JSON body 的 POST 接口 ═══
@app.route("/api/v1/order/create", methods=["POST"])
def order_create():
    """需要 {"product_id": "x", "quantity": 1} 才能到达业务层;空body返回422"""
    data = request.get_json(silent=True) or {}
    if not data.get("product_id") or not data.get("quantity"):
        return jsonify({"error": "missing required fields", "required": ["product_id", "quantity"]}), 422
    return jsonify({"order_id": "ORD-001", "status": "created", "user": "anonymous"})

@app.route("/api/v1/user/update", methods=["PUT"])
def user_update():
    """需要 {"email": "x@y.com"};空body返回422"""
    data = request.get_json(silent=True) or {}
    if not data.get("email"):
        return jsonify({"error": "missing required fields", "required": ["email"]}), 422
    return jsonify({"success": True, "updated_by": "anonymous"})

@app.route("/api/v1/admin/delete/<item_id>", methods=["DELETE"])
def admin_delete(item_id):
    """漏洞:无任何鉴权的删除操作"""
    return jsonify({"deleted": item_id, "by": "anonymous"})

@app.route("/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=7200)
