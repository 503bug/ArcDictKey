#!/usr/bin/env python3
"""只更新 Worker 代码与密钥，不动 D1/KV 数据。"""
import json, os, secrets, sys, urllib.request, uuid
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

API = "https://api.cloudflare.com/client/v4"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
state = json.load(open(os.path.join(REPO, "cloud/.deploy-state.json")))
ACCOUNT = state["account"]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused")

def call(method, path, raw=None, content_type=None):
    req = urllib.request.Request(API + path, method=method)
    if content_type:
        req.add_header("Content-Type", content_type)
    add_surrogate_to_request(req, "custom.cloudflare", allowed_hosts=["api.cloudflare.com"])
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, data=raw, timeout=60) as resp:
            return read_json_response(resp)
    except urllib.error.HTTPError as e:
        print(f"FAIL {method} {path} -> {e.code} {e.read().decode(errors='replace')[:800]}")
        sys.exit(1)

if "ip_hmac_key" not in state:
    state["ip_hmac_key"] = secrets.token_hex(32)

metadata = {
    "main_module": "worker.js",
    "compatibility_date": "2024-11-01",
    "bindings": [
        {"type": "d1", "name": "DB", "id": state["db_id"]},
        {"type": "kv_namespace", "name": "KV", "namespace_id": state["kv_id"]},
        {"type": "secret_text", "name": "ADMIN_TOKEN", "text": state["admin_token"]},
        {"type": "secret_text", "name": "IP_HMAC_KEY", "text": state["ip_hmac_key"]},
    ],
}
worker_js = open(os.path.join(REPO, "cloud/worker.js"), "rb").read()
boundary = "----adk" + uuid.uuid4().hex
parts = [
    f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\n"
    f"Content-Type: application/json\r\n\r\n{json.dumps(metadata)}\r\n".encode(),
    f"--{boundary}\r\nContent-Disposition: form-data; name=\"worker.js\"; "
    f"filename=\"worker.js\"\r\nContent-Type: application/javascript+module\r\n\r\n".encode()
    + worker_js + b"\r\n",
    f"--{boundary}--\r\n".encode(),
]
out = call("PUT", f"/accounts/{ACCOUNT}/workers/scripts/arcdictkey-share",
           raw=b"".join(parts),
           content_type=f"multipart/form-data; boundary={boundary}")
assert out.get("success"), out
json.dump(state, open(os.path.join(REPO, "cloud/.deploy-state.json"), "w"))
print("worker updated with IP_HMAC_KEY")
