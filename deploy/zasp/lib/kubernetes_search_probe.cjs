// Operator-only read probe. Read the optional mTLS identity from the exec input pipe.
const { readFileSync } = require("node:fs");
const https = require("node:https");
const http = require("node:http");

const options = JSON.parse(readFileSync(0, "utf8"));
const tls = Boolean(options.host);
function get(path, identity = true) {
  const client = tls ? https : http;
  return new Promise((resolve, reject) => {
    const request = client.get({
      hostname: tls ? options.host : "127.0.0.1",
      port: tls ? 9443 : 9200,
      path, agent: false, ca: options.ca,
      ...(tls && identity && { cert: options.pem, key: options.pem }),
    }, response => {
      let text = "";
      response.setEncoding("utf8");
      response.on("data", chunk => {
        text += chunk;
        if (text.length > 16384) request.destroy(new Error("response too large"));
      });
      response.on("error", reject);
      response.on("end", () => {
        try {
          if (response.statusCode !== 200) throw new Error("unexpected search response");
          resolve(JSON.parse(text));
        } catch (err) { reject(err); }
      });
    });
    request.setTimeout(8000, () => request.destroy(new Error("search timeout")));
    request.on("error", reject);
  });
}

(async () => {
  if (tls) {
    let denied = false;
    try { await get("/", false); } catch { denied = true; }
    if (!denied) throw new Error("anonymous search allowed");
  }
  const root = await get("/");
  if (root.cluster_uuid !== options.uuid || !options.nodes.includes(root.name)) throw new Error("wrong cluster");
  for (const name of options.indices) {
    const response = await get("/" + encodeURIComponent(name) +
      "/_search?size=0&track_total_hits=true&allow_partial_search_results=false&filter_path=timed_out,_shards,hits.total");
    if (response.timed_out !== false || response._shards.failed !== 0 ||
        !(response._shards.successful > 0) || response._shards.successful !== response._shards.total ||
        response.hits.total.relation !== "eq") throw new Error("incomplete search");
  }
  console.log("ok");
})().catch(() => { process.exitCode = 1; });
