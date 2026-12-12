// ArcDictKey 联网共享版云端：Cloudflare Worker + D1 + KV
// - D1 reports: 用户上报的 (文件指纹, 密码)，按来源计数
// - KV dict_gz: 基础字典（gzip）；dict_delta_<版本>.gz: 合并增量分片
// - KV fp_gz: 指纹表（每行 指纹\t密码，gzip）
// - KV meta: {dictVersion, dictCount, dictSha256, fpVersion, fpCount}
// 接口：
//   GET  /v1/meta              版本信息
//   GET  /v1/dict.gz           云端字典
//   GET  /v1/fingerprints.gz   指纹表
//   POST /v1/report            {fp, pw} 上报解锁记录
//   POST /v1/admin/merge       管理员手动合并（Header: X-Admin-Token）
// Cron 每日自动合并：来源数>=2 或管理员批准的记录进入字典与指纹表。

const FP_RE = /^[0-9a-f]{64}$/;

async function sha256hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function gzipBytes(text) {
  const stream = new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function handleReport(req, env) {
  let body;
  try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  const fp = String(body.fp || "").toLowerCase();
  const pw = String(body.pw || "");
  if (!FP_RE.test(fp)) return json({ error: "bad fingerprint" }, 400);
  if (pw.length === 0 || pw.length > 128 || /[\r\n\t]/.test(pw)) {
    return json({ error: "bad password" }, 400);
  }
  // 来源标识：IP 的带密钥 HMAC，不存原始 IP；密钥在 Worker secret，
  // 固定盐哈希可被 IPv4 全量枚举还原，不能用。
  const ip = req.headers.get("CF-Connecting-IP") || "unknown";
  let src;
  if (env.IP_HMAC_KEY) {
    const key = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(env.IP_HMAC_KEY),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(ip));
    src = [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 16);
  } else {
    src = (await sha256hex("arcdictkey-src:" + ip)).slice(0, 16);
  }

  // 限流：同一来源每天最多 200 条
  const today = new Date().toISOString().slice(0, 10);
  const rl = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM report_sources WHERE src = ? AND day = ?"
  ).bind(src, today).first();
  if (rl && rl.n >= 200) return json({ error: "rate limited" }, 429);

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO reports (fp, pw, hits, first_seen, last_seen, status)
       VALUES (?, ?, 1, unixepoch(), unixepoch(), 'pending')
       ON CONFLICT(fp, pw) DO UPDATE SET hits = hits + 1, last_seen = unixepoch()`
    ).bind(fp, pw),
    env.DB.prepare(
      "INSERT OR IGNORE INTO report_sources (fp, pw, src, day) VALUES (?, ?, ?, ?)"
    ).bind(fp, pw, src, today),
  ]);
  return json({ ok: true });
}

async function gunzipText(data) {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream("gzip"));
  return await new Response(stream).text();
}

// 合并只处理未合并记录，新增密码/指纹写成增量分片（dict_delta_<版本>.gz），
// 不再全量解压/去重/gzip 701 万条字典（Worker 128MB 内存与 KV 25MB 单值上限）。
// 程序端按 meta.deltas 依次拉取基础字典与增量分片。
async function merge(env) {
  const rows = await env.DB.prepare(
    `SELECT r.fp, r.pw FROM reports r
     WHERE r.status <> 'merged'
       AND (r.status = 'approved'
        OR (SELECT COUNT(DISTINCT src) FROM report_sources s
            WHERE s.fp = r.fp AND s.pw = r.pw) >= 2)`
  ).all();
  const records = rows.results || [];
  if (records.length === 0) return { merged: 0 };

  const meta = JSON.parse((await env.KV.get("meta")) || "{}");
  meta.deltas = meta.deltas || [];
  meta.fpDeltas = meta.fpDeltas || [];

  const knownPw = new Set();
  for (const d of meta.deltas) {
    const gz = await env.KV.get(d.key, "arrayBuffer");
    if (gz) for (const line of (await gunzipText(gz)).split("\n")) if (line) knownPw.add(line);
  }
  const knownFp = new Set();
  for (const d of meta.fpDeltas) {
    const gz = await env.KV.get(d.key, "arrayBuffer");
    if (gz) for (const line of (await gunzipText(gz)).split("\n")) {
      const fp = line.split("\t")[0]; if (fp) knownFp.add(fp);
    }
  }

  const newPw = [];
  const newFp = [];
  for (const r of records) {
    if (!knownPw.has(r.pw)) { knownPw.add(r.pw); newPw.push(r.pw); }
    if (!knownFp.has(r.fp)) { knownFp.add(r.fp); newFp.push(r.fp + "\t" + r.pw); }
  }

  const version = (meta.dictVersion || 0) + 1;
  if (newPw.length > 0) {
    const txt = newPw.join("\n") + "\n";
    const gz = await gzipBytes(txt);
    if (gz.byteLength > 24 * 1024 * 1024) return { error: "delta too large", merged: 0 };
    const key = `dict_delta_${version}.gz`;
    await env.KV.put(key, gz);
    meta.deltas.push({ key, count: newPw.length, sha256: await sha256hex(txt) });
    meta.dictCount = (meta.dictCount || 0) + newPw.length;
  }
  if (newFp.length > 0) {
    const txt = newFp.join("\n") + "\n";
    const gz = await gzipBytes(txt);
    if (gz.byteLength > 24 * 1024 * 1024) return { error: "fp delta too large", merged: 0 };
    const key = `fp_delta_${version}.gz`;
    await env.KV.put(key, gz);
    meta.fpDeltas.push({ key, count: newFp.length, sha256: await sha256hex(txt) });
    meta.fpCount = (meta.fpCount || 0) + newFp.length;
    meta.fpVersion = version;
  }
  meta.dictVersion = version;
  meta.updatedAt = new Date().toISOString();
  await env.KV.put("meta", JSON.stringify(meta));

  const stmt = env.DB.prepare(
    "UPDATE reports SET status = 'merged' WHERE fp = ? AND pw = ?");
  await env.DB.batch(records.map(r => stmt.bind(r.fp, r.pw)));
  return { merged: records.length, dictAdded: newPw.length, fpAdded: newFp.length, meta };
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    if (req.method === "GET" && path === "/v1/meta") {
      const meta = (await env.KV.get("meta")) || "{}";
      return new Response(meta, { headers: { "Content-Type": "application/json" } });
    }
    if (req.method === "GET" && /^\/v1\/(dict|fp)_delta_\d+\.gz$/.test(path)) {
      const key = path.slice(4);
      const data = await env.KV.get(key, "arrayBuffer");
      if (!data) return json({ error: "not ready" }, 404);
      return new Response(data, { headers: { "Content-Type": "application/gzip" } });
    }
    if (req.method === "GET" && (path === "/v1/dict.gz" || path === "/v1/fingerprints.gz")) {
      const key = path === "/v1/dict.gz" ? "dict_gz" : "fp_gz";
      const data = await env.KV.get(key, "arrayBuffer");
      if (!data) return json({ error: "not ready" }, 404);
      return new Response(data, { headers: { "Content-Type": "application/gzip" } });
    }
    if (req.method === "POST" && path === "/v1/report") {
      return handleReport(req, env);
    }
    if (req.method === "POST" && path === "/v1/admin/merge") {
      if (!env.ADMIN_TOKEN || req.headers.get("X-Admin-Token") !== env.ADMIN_TOKEN) {
        return json({ error: "unauthorized" }, 401);
      }
      return json(await merge(env));
    }
    return json({ error: "not found" }, 404);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(merge(env));
  },
};
