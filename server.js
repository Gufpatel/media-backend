const express = require("express");
const crypto = require("crypto");
const { Readable } = require("stream");

const app = express();
app.use(express.json());
app.set("trust proxy", 1);

const PORT = process.env.PORT || 3000;
const SIGNING_SECRET = "change_this_to_a_long_random_secret_key";

function signProxyUrl(baseUrl, targetUrl, ttlSeconds = 1800) {
  const expires = Math.floor(Date.now() / 1000) + ttlSeconds;
  const payload = `${targetUrl}|${expires}`;
  const sig = crypto.createHmac("sha256", SIGNING_SECRET).update(payload).digest("hex");
  return `${baseUrl}/fetch?url=${encodeURIComponent(targetUrl)}&expires=${expires}&signature=${sig}`;
}

function isAllowedPublicUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (!["http:", "https:"].includes(u.protocol)) return false;
    // Basic SSRF guard: localhost / private IPs block karo
    const host = u.hostname.toLowerCase();
    if (host === "localhost" || host.startsWith("127.") || host.startsWith("10.") || host.startsWith("192.168.")) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

// 1. Metadata & Format Resolver API
app.post("/api/resolve", async (req, res) => {
  const { url } = req.body || {};
  if (!url || !isAllowedPublicUrl(url)) {
    return res.status(400).json({ error: "Valid public HTTP/HTTPS media URL bhejein" });
  }

  const baseUrl = `${req.protocol}://${req.get("host")}`;
  const cleanPath = url.split("?")[0].toLowerCase();

  try {
    // Case A: HLS (.m3u8) Master Playlist -> Real resolutions parse karo
    if (cleanPath.endsWith(".m3u8")) {
      const resp = await fetch(url);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const text = await resp.text();
      const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const formats = [];

      for (let i = 0; i < lines.length; i++) {
        if (lines[i].startsWith("#EXT-X-STREAM-INF:")) {
          const resMatch = lines[i].match(/RESOLUTION=\d+x(\d+)/);
          const bwMatch = lines[i].match(/BANDWIDTH=(\d+)/);
          const quality = resMatch ? `${resMatch[1]}p` : "Auto";
          const detail = bwMatch ? `${Math.round(Number(bwMatch[1]) / 1000)} kbps` : "HLS";
          const next = lines.slice(i + 1).find((l) => !l.startsWith("#"));
          if (next) {
            const resolved = new URL(next, url).toString();
            formats.push({
              quality,
              detail,
              isHls: true,
              directUrl: resolved,
              proxyUrl: signProxyUrl(baseUrl, resolved),
            });
          }
        }
      }

      if (formats.length === 0) {
        formats.push({
          quality: "Default",
          detail: "HLS",
          isHls: true,
          directUrl: url,
          proxyUrl: signProxyUrl(baseUrl, url),
        });
      }
      return res.json({ title: "HLS Stream", formats });
    }

    // Case B: Direct MP4 / Media URL -> HEAD se size & content-type verify karo
    const head = await fetch(url, { method: "HEAD" });
    const contentType = head.headers.get("content-type") || "";
    if (contentType.includes("text/html")) {
      return res.status(422).json({ error: "Ye HTML webpage hai, direct media stream nahi" });
    }
    const sizeBytes = Number(head.headers.get("content-length") || 0);
    const sizeMb = sizeBytes > 0 ? `${(sizeBytes / (1024 * 1024)).toFixed(1)} MB` : "MP4";

    return res.json({
      title: cleanPath.split("/").pop() || "Video",
      formats: [
        {
          quality: "Original",
          detail: sizeMb,
          isHls: false,
          directUrl: url,
          proxyUrl: signProxyUrl(baseUrl, url),
        },
      ],
    });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

// 2. Signed Proxy Fallback (Server 2)
app.get("/fetch", async (req, res) => {
  const { url, expires, signature } = req.query;
  if (!url || !expires || !signature || !isAllowedPublicUrl(String(url))) {
    return res.status(400).send("Invalid request");
  }
  if (Math.floor(Date.now() / 1000) > Number(expires)) {
    return res.status(403).send("Link expired");
  }

  const expected = crypto
    .createHmac("sha256", SIGNING_SECRET)
    .update(`${url}|${expires}`)
    .digest("hex");

  if (!crypto.timingSafeEqual(Buffer.from(String(signature)), Buffer.from(expected))) {
    return res.status(403).send("Invalid signature");
  }

  try {
    const upstream = await fetch(String(url));
    if (!upstream.ok || !upstream.body) return res.status(upstream.status).send("Upstream error");

    res.setHeader("Content-Type", upstream.headers.get("content-type") || "application/octet-stream");
    res.setHeader("Content-Disposition", 'attachment; filename="video.mp4"');
    if (upstream.headers.get("content-length")) {
      res.setHeader("Content-Length", upstream.headers.get("content-length"));
    }
    Readable.fromWeb(upstream.body).pipe(res);
  } catch (err) {
    res.status(500).send(err.message);
  }
});

app.listen(PORT, () => console.log(`Resolver backend running on http://localhost:${PORT}`));