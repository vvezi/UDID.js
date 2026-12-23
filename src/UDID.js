const express = require("express");
const plist = require("plist");
const { randomBytes, randomUUID } = require("node:crypto");
const { readFileSync } = require("node:fs");
const deviceVerifier = require("./verify");

function tokenStore(ttl) {
  const entries = new Map();
  return {
    issue(value) {
      if (entries.size >= 4096) return null;
      const key = randomBytes(32).toString("hex");
      const timer = setTimeout(() => entries.delete(key), ttl);
      timer.unref();
      entries.set(key, { value, timer, expires: Date.now() + ttl });
      return key;
    },
    take(key) {
      const entry = entries.get(key);
      if (!entry) return;
      entries.delete(key);
      clearTimeout(entry.timer);
      if (Date.now() < entry.expires) return entry.value;
    }
  };
}

function createApp(publicUrl, caPem) {
  const url = new URL(publicUrl);
  if (url.protocol !== "https:" || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash) {
    throw new Error("PUBLIC_URL must be an HTTPS origin");
  }
  const verify = deviceVerifier(caPem);
  const challenges = tokenStore(10 * 60_000);
  const results = tokenStore(60_000);
  const app = express();
  app.use((req, res, next) => {
    res.set({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
    next();
  });
  app.get("/", (req, res) => res.redirect("/enroll"));
  app.get("/enroll", (req, res) => {
    const Challenge = challenges.issue(true);
    if (!Challenge) return res.sendStatus(503);
    const profile = {
      PayloadType: "Profile Service",
      PayloadVersion: 1,
      PayloadIdentifier: "com.example.udid",
      PayloadUUID: randomUUID(),
      PayloadDisplayName: "UDID.js",
      PayloadDescription: "Send your device UDID and OS version to " + url.host,
      PayloadContent: {
        URL: url.origin + "/profile",
        Challenge,
        DeviceAttributes: ["UDID", "VERSION"]
      }
    };
    res.attachment("udid.mobileconfig").type("application/x-apple-aspen-config")
      .send(plist.build(profile));
  });

  let active = 0;
  app.post("/profile", express.raw({ type: () => true, limit: "2mb", inflate: false }), async (req, res) => {
    if (!req.body?.length) return res.sendStatus(400);
    if (active >= 8) return res.sendStatus(503);
    let content;
    active++;
    try {
      content = await verify(req.body);
    } finally {
      active--;
    }
    if (!content) return res.sendStatus(403);
    let device;
    try {
      device = plist.parse(content.toString("utf8"));
    } catch {
      return res.sendStatus(400);
    }
    const { UDID, VERSION, CHALLENGE } = device || {};
    if (typeof UDID !== "string" || !/^(?:[a-f0-9]{40}|[a-f0-9]{8}-[a-f0-9]{16})$/i.test(UDID) ||
        typeof VERSION !== "string" || !VERSION.length || VERSION.length > 128) {
      return res.sendStatus(400);
    }
    if (!challenges.take(CHALLENGE)) return res.sendStatus(403);
    const token = results.issue({ UDID, VERSION });
    if (!token) return res.sendStatus(503);
    res.redirect(301, url.origin + "/result/" + token);
  });

  app.get("/result/:token", (req, res) => {
    if (req.method !== "GET") return res.sendStatus(405);
    const result = results.take(req.params.token);
    if (!result) return res.sendStatus(410);
    res.json(result);
  });
  app.use((err, req, res, next) => {
    res.sendStatus(err.status === 413 || err.status === 415 ? err.status : 500);
  });
  return app;
}

if (require.main === module) {
  const { PUBLIC_URL, DEVICE_CA_FILE, PORT = 5555 } = process.env;
  if (!PUBLIC_URL || !DEVICE_CA_FILE) throw new Error("Set PUBLIC_URL and DEVICE_CA_FILE");
  createApp(PUBLIC_URL, readFileSync(DEVICE_CA_FILE, "utf8"))
    .listen(PORT, () => console.log("Listening on port " + PORT));
}
module.exports = createApp;