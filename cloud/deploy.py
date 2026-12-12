#!/usr/bin/env python3
"""部署 ArcDictKey 共享版云端：D1 + KV + Worker + 初始字典种子。"""
import gzip
import hashlib
import json
import os
import secrets
import sys
import urllib.request
import uuid

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

API = "https://api.cloudflare.com/client/v4"
ALLOWED = ["api.cloudflare.com"]
ACCOUNT = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
REPO = os.environ.get("ARCDICTKEY_REPO", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused")


def call(method, path, body=None, raw=None, content_type=None):
    req = urllib.request.Request(API + path, method=method)
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    elif content_type:
        req.add_header("Content-Type", content_type)
    add_surrogate_to_request(req, "custom.cloudflare", allowed_hosts=ALLOWED)
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, data=data, timeout=60) as resp:
            return read_json_response(resp)
    except urllib.error.HTTPError as e:
        print(f"FAIL {method} {path} -> {e.code} {e.read().decode(errors='replace')[:800]}")
        sys.exit(1)


def main():
    if not ACCOUNT:
        print("请设置环境变量 CLOUDFLARE_ACCOUNT_ID"); sys.exit(1)
    # 1. D1 数据库
    out = call("GET", f"/accounts/{ACCOUNT}/d1/database")
    dbs = {d["name"]: d["uuid"] for d in out.get("result") or []}
    if "arcdictkey-share" in dbs:
        db_id = dbs["arcdictkey-share"]
    else:
        out = call("POST", f"/accounts/{ACCOUNT}/d1/database", {"name": "arcdictkey-share"})
        db_id = out["result"]["uuid"]
    print("D1:", db_id)

    schema = open(os.path.join(REPO, "cloud/schema.sql")).read()
    out = call("POST", f"/accounts/{ACCOUNT}/d1/database/{db_id}/query", {"sql": schema})
    assert out.get("success"), out
    print("schema ok")

    # 2. KV 命名空间
    out = call("GET", f"/accounts/{ACCOUNT}/storage/kv/namespaces?per_page=100")
    nss = {n["title"]: n["id"] for n in out.get("result") or []}
    if "arcdictkey-share" in nss:
        kv_id = nss["arcdictkey-share"]
    else:
        out = call("POST", f"/accounts/{ACCOUNT}/storage/kv/namespaces",
                   {"title": "arcdictkey-share"})
        kv_id = out["result"]["id"]
    print("KV:", kv_id)

    # 3. 初始字典种子：现有内置字典 64,690 条
    dict_gz_path = os.path.join(REPO, "client/resources/dict/passwd.txt.gz")
    dict_txt = gzip.open(dict_gz_path, "rt", encoding="utf-8").read()
    lines = [l for l in dict_txt.split("\n") if l.strip()]
    dict_txt = "\n".join(lines) + "\n"
    meta = {
        "dictVersion": 1,
        "dictCount": len(lines),
        "dictSha256": hashlib.sha256(dict_txt.encode()).hexdigest(),
        "fpVersion": 1,
        "fpCount": 0,
    }
    kv_base = f"/accounts/{ACCOUNT}/storage/kv/namespaces/{kv_id}/values"
    for key, data in [
        ("dict_txt", dict_txt.encode()),
        ("dict_gz", gzip.compress(dict_txt.encode())),
        ("fp_txt", b""),
        ("fp_gz", gzip.compress(b"")),
        ("meta", json.dumps(meta).encode()),
    ]:
        out = call("PUT", f"{kv_base}/{key}", raw=data,
                   content_type="application/octet-stream")
        assert out.get("success"), (key, out)
    print("seed ok, dict lines:", len(lines))

    # 4. Worker 上传（multipart：metadata + worker.js）
    admin_token = secrets.token_hex(24)
    metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2024-11-01",
        "bindings": [
            {"type": "d1", "name": "DB", "id": db_id},
            {"type": "kv_namespace", "name": "KV", "namespace_id": kv_id},
            {"type": "secret_text", "name": "ADMIN_TOKEN", "text": admin_token},
        ],
    }
    worker_js = open(os.path.join(REPO, "cloud/worker.js"), "rb").read()
    boundary = "----adk" + uuid.uuid4().hex
    parts = []
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\n"
        f"Content-Type: application/json\r\n\r\n{json.dumps(metadata)}\r\n".encode())
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"worker.js\"; "
        f"filename=\"worker.js\"\r\nContent-Type: application/javascript+module\r\n\r\n".encode()
        + worker_js + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    out = call("PUT", f"/accounts/{ACCOUNT}/workers/scripts/arcdictkey-share",
               raw=b"".join(parts),
               content_type=f"multipart/form-data; boundary={boundary}")
    assert out.get("success"), out
    print("worker uploaded")

    # 5. Cron 每日合并
    out = call("PUT", f"/accounts/{ACCOUNT}/workers/scripts/arcdictkey-share/schedules",
               [{"cron": "17 3 * * *"}])
    print("cron:", out.get("success"))

    # 6. workers.dev 子域
    out = call("GET", f"/accounts/{ACCOUNT}/workers/subdomain")
    subdomain = (out.get("result") or {}).get("subdomain")
    if not subdomain:
        # 新账号可能未设子域，用账号名推导并尝试创建
        name = "arcdictkey" + ACCOUNT[:6]
        out = call("PUT", f"/accounts/{ACCOUNT}/workers/subdomain", {"subdomain": name})
        subdomain = (out.get("result") or {}).get("subdomain", name)
    out = call("PUT", f"/accounts/{ACCOUNT}/workers/scripts/arcdictkey-share/subdomain",
               {"enabled": True})
    print("subdomain enabled:", out.get("success"))

    endpoint = f"https://arcdictkey-share.{subdomain}.workers.dev"
    state = {"account": ACCOUNT, "db_id": db_id, "kv_id": kv_id,
             "endpoint": endpoint, "admin_token": admin_token, "meta": meta}
    state_path = os.path.expanduser("~/workspace/arcdictkey/cloud/.deploy-state.json")
    with open(state_path, "w") as f:
        json.dump(state, f, indent=2)
    os.chmod(state_path, 0o600)
    print("ENDPOINT:", endpoint)


if __name__ == "__main__":
    main()
