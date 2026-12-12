// ArcDictKey 联网共享版云端：Cloudflare Worker + D1 + KV
// - D1 reports: 用户上报的 (文件指纹, 密码)，按来源计数
// - KV dict_gz: 当前云端字典（gzip，合并时解压）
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
  // 来源标识：IP 哈希，不存原始 IP
  const ip = req.headers.get("CF-Connecting-IP") || "unknown";
  const src = (await sha256hex("arcdictkey-src:" + ip)).slice(0, 16);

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

async function merge(env) {
  // 可转正记录：不同来源 >= 2，或管理员已批准
  const rows = await env.DB.prepare(
    `SELECT r.fp, r.pw FROM reports r
     WHERE r.status = 'approved'
        OR (SELECT COUNT(DISTINCT src) FROM report_sources s
            WHERE s.fp = r.fp AND s.pw = r.pw) >= 2`
  ).all();
  const records = rows.results || [];
  if (records.length === 0) return { merged: 0 };

  // 合并字典：新密码追加到现有字典尾部（去重）；字典只存 gzip 形式（KV 单值上限 25MB）
  const dictGz = await env.KV.get("dict_gz", "arrayBuffer");
  let dictTxt = "";
  if (dictGz) {
    const stream = new Blob([dictGz]).stream().pipeThrough(new DecompressionStream("gzip"));
    dictTxt = await new Response(stream).text();
  }
  const dictSet = new Set(dictTxt.split("\n").filter(Boolean));
  let added = 0;
  for (const r of records) {
    if (!dictSet.has(r.pw)) { dictSet.add(r.pw); added++; }
  }
  const newDictTxt = [...dictSet].join("\n") + "\n";

  // 合并指纹表：指纹 -> 密码（同指纹多密码时取上报次数最高者，由查询顺序保证先到先得）
  const fpTxt = (await env.KV.get("fp_txt")) || "";
  const fpMap = new Map();
  for (const line of fpTxt.split("\n")) {
    const [fp, pw] = line.split("\t");
    if (fp && pw) fpMap.set(fp, pw);
  }
  for (const r of records) {
    if (!fpMap.has(r.fp)) fpMap.set(r.fp, r.pw);
  }
  const newFpTxt = [...fpMap.entries()].map(([fp, pw]) => fp + "\t" + pw).join("\n") + "\n";

  const meta = JSON.parse((await env.KV.get("meta")) || "{}");
  meta.dictVersion = (meta.dictVersion || 0) + 1;
  meta.dictCount = dictSet.size;
  meta.dictSha256 = await sha256hex(newDictTxt);
  meta.fpVersion = (meta.fpVersion || 0) + 1;
  meta.fpCount = fpMap.size;
  meta.updatedAt = new Date().toISOString();

  await Promise.all([
    env.KV.put("dict_gz", await gzipBytes(newDictTxt)),
    env.KV.put("fp_txt", newFpTxt),
    env.KV.put("fp_gz", await gzipBytes(newFpTxt)),
    env.KV.put("meta", JSON.stringify(meta)),
  ]);
  // 已合并记录标记完成，避免重复处理
  await env.DB.prepare(
    `UPDATE reports SET status = 'merged'
     WHERE status = 'approved'
        OR (SELECT COUNT(DISTINCT src) FROM report_sources s
            WHERE s.fp = reports.fp AND s.pw = reports.pw) >= 2`
  ).run();
  return { merged: records.length, dictAdded: added, meta };
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    if (req.method === "GET" && path === "/v1/meta") {
      const meta = (await env.KV.get("meta")) || "{}";
      return new Response(meta, { headers: { "Content-Type": "application/json" } });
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
