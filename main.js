const { app, BrowserWindow, shell, ipcMain, session, safeStorage, protocol, net, Menu, clipboard, dialog, nativeTheme, screen, webContents, powerMonitor, desktopCapturer } = require("electron");
require(require("path").join(__dirname, "diag.js"));

// Security: web pages (webviews) may only use the two ad-blocker channels. Every other IPC channel is for the app's own UI,
// so a malicious page can never reach the password vault, downloads, sync, settings, etc.
{
  const GUEST_OK = new Set(["ad-base", "ad-dom"]);
  const blocked = (e, ch) => { try { return e.sender.getType() === "webview" && !GUEST_OK.has(ch); } catch (x) { return true; } };
  const h = ipcMain.handle.bind(ipcMain), o = ipcMain.on.bind(ipcMain);
  ipcMain.handle = (ch, fn) => h(ch, (e, ...a) => { if (blocked(e, ch)) throw new Error("Not allowed"); return fn(e, ...a); });
  ipcMain.on = (ch, fn) => o(ch, (e, ...a) => { if (blocked(e, ch)) { e.returnValue = null; return; } return fn(e, ...a); });
}

const path = require("path");
const fs = require("fs");
const { pathToFileURL } = require("url");
const { spawn, execFile } = require("child_process");
const crypto = require("crypto");
const { components } = require("electron"); // only exists in the Widevine (castlabs) Electron build

// While the login screen is showing, the page can't use the sensitive parts of the app
// (saved passwords, extensions, DevTools, new windows ...). Set to true at startup if a login is set up.
let appLocked = false;
const LOCKED_DENY = /^(pw-|vault-|blob-|clip-copy$|devtools-app$|download-|downloads-clear$|ext-(add|import|toggle|remove|update-all)|clear-data$|sync-|profile-|new-window$|tile-windows$|choose-folder$|open-folder$|open-file-dialog$|hello-verify$)/;
const _ipcHandle = ipcMain.handle.bind(ipcMain);
ipcMain.handle = (ch, fn) => _ipcHandle(ch, (e, ...a) => (appLocked && LOCKED_DENY.test(ch) ? null : fn(e, ...a)));

// ---------- profiles: each profile has its own data folder and runs as its own instance ----------
const BASE_USERDATA = app.getPath("userData");
const PROFILE = (() => {
  const a = (process.argv.find((x) => /^--profile=/.test(x)) || "").slice(10).replace(/[^\w \-]/g, "").trim();
  return a && a.toLowerCase() !== "default" ? a : "";
})();
if (PROFILE) app.setPath("userData", path.join(BASE_USERDATA + " Profiles", PROFILE));

// ---------- default browser support: one instance, links open as new tabs ----------
const gotLock = app.requestSingleInstanceLock();
const urlFromArgs = (argv) => (argv || []).slice(1).find((a) => /^https?:\/\//i.test(a)) || "";
let pendingUrl = urlFromArgs(process.argv);
function openLink(u) {
  if (!u) return;
  if (win && !win.isDestroyed()) {
    if (win.isMinimized()) win.restore();
    win.show(); win.focus();
    win.webContents.send("open-url", u, false);
  } else pendingUrl = u;
}
app.on("second-instance", (_e, argv) => openLink(urlFromArgs(argv)));

// Google / many big sites hang or show blank pages on some PCs: QUIC (UDP) gets black-holed and GPU compositing fails.
// Force plain HTTPS/TCP and software rendering. (Delete these two lines if you want them back.)
app.commandLine.appendSwitch("disable-quic");
app.commandLine.appendSwitch("disable-blink-features", "AutomationControlled");
app.disableHardwareAcceleration();

const DEBUG_LOG = path.join(app.isPackaged ? app.getPath("userData") : __dirname, "nimbus-debug.log"); // next to main.js, or in the data folder when running as Nimbus.exe
try { fs.appendFileSync(DEBUG_LOG, new Date().toISOString() + " ===== main.js v5 started =====\n"); console.log("[debug] logging to", DEBUG_LOG); } catch (e) { console.log("[debug] cannot write", DEBUG_LOG, e && e.message); }
protocol.registerSchemesAsPrivileged([{ scheme: "nova", privileges: { standard: true, secure: true, supportFetchAPI: true } }]);

// Look like regular Chrome so sites (Google sign-in etc.) don't reject us.
app.userAgentFallback = app.userAgentFallback
  .replace(/ Electron\/[\d.]+/, "")
  .replace(new RegExp(` ${app.getName()}/\\S+`), "");

// ---------- proxy / VPN settings ----------
const cfgFile = () => path.join(app.getPath("userData"), "proxy.json");
let proxy = { enabled: false, type: "socks5", host: "", port: "", user: "", pass: "" };
function loadProxy() {
  try {
    const raw = JSON.parse(fs.readFileSync(cfgFile(), "utf8"));
    proxy = { ...proxy, ...raw };
    if (raw.passEnc && safeStorage.isEncryptionAvailable()) {
      proxy.pass = safeStorage.decryptString(Buffer.from(raw.passEnc, "base64"));
    }
  } catch (e) {}
}
function saveProxy() {
  const out = { ...proxy };
  delete out.pass;
  if (proxy.pass) {
    try {
      if (safeStorage.isEncryptionAvailable()) out.passEnc = safeStorage.encryptString(proxy.pass).toString("base64");
      else out.pass = proxy.pass;
    } catch (e) { out.pass = proxy.pass; }
  }
  try { fs.writeFileSync(cfgFile(), JSON.stringify(out)); } catch (e) {}
}
const publicProxy = () => ({
  ok: true,
  enabled: !!proxy.enabled,
  type: proxy.type,
  host: proxy.host,
  port: proxy.port,
  user: proxy.user,
  hasPass: !!proxy.pass,
});

// ---------- look like real Chrome (UA + client hints) ----------
const chromeMajor = process.versions.chrome.split(".")[0];
const plat = process.platform === "win32" ? ["Windows NT 10.0; Win64; x64", "Windows"]
  : process.platform === "darwin" ? ["Macintosh; Intel Mac OS X 10_15_7", "macOS"] : ["X11; Linux x86_64", "Linux"];
const CHROME_UA = `Mozilla/5.0 (${plat[0]}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Safari/537.36`;
// Google refuses sign-in from Electron/embedded Chromium ("This browser or app may not be secure").
// It accepts a Firefox identity, so Google's sign-in pages (and only those) get one.
const FIREFOX_UA = `Mozilla/5.0 (${process.platform === "win32" ? "Windows NT 10.0; Win64; x64" : process.platform === "darwin" ? "Macintosh; Intel Mac OS X 10.15" : "X11; Linux x86_64"}; rv:133.0) Gecko/20100101 Firefox/133.0`;
const isGoogleAuth = (u) => {
  try { const h = new URL(u).hostname; return h === "accounts.google.com" || h === "accounts.youtube.com" || h === "myaccount.google.com"; }
  catch (e) { return false; }
};
// Pretending to be Firefox on Google sign-in pages no longer works (Google sees a Chromium engine behind it and says
// "This browser or app may not be secure"). Use the normal Chrome identity everywhere; set to true to go back.
const authWin = (id) => { try { const w = webContents.fromId(id); return !!w && !w.isDestroyed() && w.getType() === "window"; } catch (e) { return false; } };
const disguised = new WeakSet();
// desktop / mobile site mode per webview (webContents id -> "mobile")
const siteModes = new Map();
const MOBILE_UA = `Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Mobile Safari/537.36`;
// ONE header handler per session (Electron keeps only the last one registered)
function hdrHandler(d, cb) {
  const h = d.requestHeaders;
  if (isGoogleAuth(d.url) && authWin(d.webContentsId)) { // Firefox identity only inside the sign-in popup
    for (const k of Object.keys(h)) if (/^sec-ch-ua/i.test(k)) delete h[k];
    h["User-Agent"] = FIREFOX_UA;
    if (cfg.dnt) { h["DNT"] = "1"; h["Sec-GPC"] = "1"; }
    return cb({ requestHeaders: h });
  }
  const mob = siteModes.get(d.webContentsId) === "mobile";
  // desktop: send Chromium's own client hints untouched (forged ones that disagree with the page's JS make Google/Cloudflare treat us as a bot)
  if (mob) {
    for (const k of Object.keys(h)) if (k.toLowerCase() === "sec-ch-ua") delete h[k];
    h["sec-ch-ua"] = `"Chromium";v="${chromeMajor}", "Google Chrome";v="${chromeMajor}", "Not_A Brand";v="24"`;
    h["sec-ch-ua-mobile"] = "?1";
    h["sec-ch-ua-platform"] = '"Android"';
    h["User-Agent"] = MOBILE_UA;
  }
  if (cfg.dnt) { h["DNT"] = "1"; h["Sec-GPC"] = "1"; }
  cb({ requestHeaders: h });
}
function disguise(ses) {
  if (disguised.has(ses)) return;
  disguised.add(ses);
  ses.setUserAgent(CHROME_UA);
  ses.webRequest.onBeforeSendHeaders(hdrHandler);
}
ipcMain.handle("site-mode", (_e, id, mode, w, h) => {
  const wc = webContents.fromId(id);
  if (!wc || wc.isDestroyed()) return false;
  if (mode === "mobile") {
    if (!siteModes.has(id)) wc.once("destroyed", () => siteModes.delete(id));
    siteModes.set(id, "mobile");
    wc.setUserAgent(MOBILE_UA);
    const W = Math.max(200, Math.round(w || 412)), H = Math.max(300, Math.round(h || 800));
    wc.enableDeviceEmulation({ screenPosition: "mobile", screenSize: { width: W, height: H }, viewPosition: { x: 0, y: 0 }, deviceScaleFactor: 0, viewSize: { width: W, height: H }, scale: 1 });
  } else {
    siteModes.delete(id);
    wc.setUserAgent(CHROME_UA); // the UI calls this on every page load; don't undo the Google sign-in identity
    try { wc.disableDeviceEmulation(); } catch (e) {}
  }
  return true;
});


// ---------- Nova Search (built-in search engine) ----------
const esc = (t) => String(t).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const unent = (t) => t
  .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
  .replace(/&#x27;|&#39;/g, "'").replace(/&nbsp;/g, " ")
  .replace(/&#(\d+);/g, (_m, n) => String.fromCharCode(+n));
const strip = (t) => unent(t.replace(/<[^>]*>/g, "")).replace(/\s+/g, " ").trim();

function parseResults(html) {
  const out = [];
  const marks = [];
  let i = -1;
  while ((i = html.indexOf("result__a", i + 1)) !== -1) marks.push(i);
  marks.forEach((m, k) => {
    const start = html.lastIndexOf("<a", m);
    const end = html.indexOf("</a>", m);
    if (start < 0 || end < 0) return;
    const tag = html.slice(start, end);
    const hm = tag.match(/href="([^"]+)"/);
    if (!hm) return;
    let url = unent(hm[1]);
    const u = url.match(/[?&]uddg=([^&]+)/);
    if (u) { try { url = decodeURIComponent(u[1]); } catch (e) {} }
    else if (url.startsWith("//")) url = "https:" + url;
    if (!/^https?:\/\//i.test(url)) return;
    const title = strip(tag.slice(tag.indexOf(">") + 1));
    const seg = html.slice(end, marks[k + 1] || html.length);
    const sn = seg.match(/result__snippet[^>]*>([\s\S]*?)<\/a>/);
    out.push({ title, url, snippet: sn ? strip(sn[1]) : "" });
  });
  return out;
}

const NOVA_CSS = `:root{color-scheme:light dark;--bg:#fff;--ink:#1b1b1b;--mut:#5f6368;--link:#1a0dab;--url:#188038;--pill:#f1f3f4;--line:#e3e6ea}
@media (prefers-color-scheme:dark){:root{--bg:#16202e;--ink:#eee;--mut:#a8abb0;--link:#8ab4f8;--url:#81c995;--pill:#25303f;--line:#2f3b4d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px -apple-system,"Segoe UI",Roboto,Arial,sans-serif}
header{display:flex;align-items:center;gap:18px;padding:16px 24px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg)}
.logo{font-size:24px;font-weight:700;letter-spacing:-.5px;text-decoration:none;color:var(--ink);white-space:nowrap}.logo b{color:#4a8cf7}
form{flex:1;max-width:680px}input{width:100%;height:46px;border:1px solid var(--line);border-radius:23px;padding:0 20px;font-size:16px;background:var(--pill);color:var(--ink);outline:0}
input:focus{border-color:#4a8cf7;box-shadow:0 0 0 3px rgba(74,140,247,.25)}
main{max-width:720px;margin:0 auto;padding:18px 24px 60px}.r{margin:0 0 26px}.u{font-size:13px;color:var(--url);margin-bottom:3px;word-break:break-all}
.r a.t{font-size:20px;color:var(--link);text-decoration:none;line-height:1.3}.r a.t:hover{text-decoration:underline}.r p{margin:4px 0 0;color:var(--mut);line-height:1.5;font-size:14.5px}
.msg{margin-top:60px;text-align:center;color:var(--mut)}.msg a{color:var(--link)}.home{margin-top:18vh;text-align:center}.home .logo{font-size:56px}.home form{margin:28px auto 0;max-width:600px}
.alt{margin-top:30px;font-size:14px;color:var(--mut)}.alt a{color:var(--link);margin-right:14px}`;

// NovaSearch app, served from nova://search/ (the page itself uses #/search?q=... routing)
const NOVA_FILE = path.join(__dirname, "nova-search.html");
// NovaSearch fetches its results from /api/search (plus /api/credits, /api/keys/*) on the site it was deployed to.
// Set that site's origin here (or via the NOVA_API_ORIGIN env var), e.g. "https://your-novasearch-site.com"
const NOVA_API_ORIGIN = process.env.NOVA_API_ORIGIN || "";
async function handleNova(req) {
  const u = new URL(req.url);
  if (u.pathname.startsWith("/api/")) {
    const json = (status, obj) => new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
    if (!NOVA_API_ORIGIN) return json(503, { error: "NOVA_API_ORIGIN is not set in main.js" });
    try {
      const init = { method: req.method, headers: { accept: req.headers.get("accept") || "*/*" } };
      const ct = req.headers.get("content-type"); if (ct) init.headers["content-type"] = ct;
      if (req.method !== "GET" && req.method !== "HEAD") init.body = await req.arrayBuffer();
      return await net.fetch(NOVA_API_ORIGIN.replace(/\/$/, "") + u.pathname + u.search, init);
    } catch (e) { return json(502, { error: "proxy_failed" }); }
  }
  // old-style nova://search/?q=foo links -> NovaSearch hash route
  const q = (u.searchParams.get("q") || "").trim();
  if (q) return Response.redirect("nova://search/#/search?q=" + encodeURIComponent(q), 302);
  if (u.pathname !== "/" && u.pathname !== "" && u.pathname !== "/index.html") return new Response("", { status: 404 });
  try {
    const html = await fs.promises.readFile(NOVA_FILE);
    return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  } catch (e) {
    return new Response("NovaSearch file missing: put nova-search.html next to main.js", { status: 500, headers: { "content-type": "text/plain; charset=utf-8" } });
  }
}

const novaSessions = new WeakSet();
function ensureNova(ses) {
  if (novaSessions.has(ses)) return;
  novaSessions.add(ses);
  ses.protocol.handle("nova", handleNova);
}


// ---------- downloads ----------
const downloads = [];
const dlItems = new Map();
const dlHooked = new WeakSet();
const dlFile = () => path.join(app.getPath("userData"), "downloads.json");
function loadDownloads() {
  try {
    JSON.parse(fs.readFileSync(dlFile(), "utf8")).forEach((d) => {
      if (d.state === "progressing" || d.state === "paused") d.state = "interrupted";
      downloads.push(d);
    });
  } catch (e) {}
}
function saveDownloads() {
  try { fs.writeFileSync(dlFile(), JSON.stringify(downloads.slice(0, 200))); } catch (e) {}
}
function pushDl(d) {
  if (win && !win.isDestroyed()) win.webContents.send("download-update", d);
}
function hookDownloads(ses) {
  if (dlHooked.has(ses)) return;
  dlHooked.add(ses);
  ses.on("will-download", (_e, item) => {
    const dir = cfg.downloadDir && fs.existsSync(cfg.downloadDir) ? cfg.downloadDir : app.getPath("downloads");
    const raw = item.getFilename() || "download";
    const ext = path.extname(raw), base = path.basename(raw, ext);
    let p = path.join(dir, raw), n = 1;
    if (!cfg.askDownload) {
      while (fs.existsSync(p)) p = path.join(dir, `${base} (${n++})${ext}`);
      item.setSavePath(p);
    }
    const d = { id: Date.now() + "-" + Math.random().toString(36).slice(2, 7), name: path.basename(p), url: item.getURL(), path: p, total: item.getTotalBytes(), received: 0, state: "progressing", time: Date.now() };
    downloads.unshift(d);
    dlItems.set(d.id, item);
    pushDl(d);
    item.on("updated", (_ev, state) => {
      d.received = item.getReceivedBytes();
      d.total = item.getTotalBytes();
      d.state = state === "interrupted" ? "interrupted" : item.isPaused() ? "paused" : "progressing";
      pushDl(d);
    });
    item.once("done", (_ev, state) => {
      d.received = item.getReceivedBytes();
      d.state = state;
      const sp = item.getSavePath();
      if (sp) { d.path = sp; d.name = path.basename(sp); }
      dlItems.delete(d.id);
      saveDownloads();
      pushDl(d);
    });
  });
}
const findDl = (id) => downloads.find((d) => d.id === id);
ipcMain.handle("downloads-get", () => downloads);
// real Windows/macOS icon for a downloaded file
ipcMain.handle("file-icon", async (_e, id) => {
  const d = findDl(id);
  if (!d) return "";
  try { const img = await app.getFileIcon(d.path, { size: "large" }); return img.isEmpty() ? "" : img.toDataURL(); } catch (e) { return ""; }
});
// open files from this computer (File picker, Ctrl+O, or dropping files on the window)
function openLocalFiles(sender, paths) {
  (paths || []).forEach((p) => { try { if (fs.existsSync(p)) sender.send("open-url", pathToFileURL(p).href, false); } catch (e) {} });
}
ipcMain.handle("open-file-dialog", async (e) => {
  const r = await dialog.showOpenDialog(BrowserWindow.fromWebContents(e.sender) || win, { title: "Open a file", properties: ["openFile", "multiSelections"] });
  if (!r.canceled) openLocalFiles(e.sender, r.filePaths);
  return !r.canceled;
});
ipcMain.on("drop-files", (e, paths) => openLocalFiles(e.sender, paths));
ipcMain.handle("download-open", (_e, id) => { const d = findDl(id); if (d) return shell.openPath(d.path); });
ipcMain.handle("download-show", (_e, id) => { const d = findDl(id); if (d) shell.showItemInFolder(d.path); });
ipcMain.handle("download-cancel", (_e, id) => { const it = dlItems.get(id); if (it) it.cancel(); });
ipcMain.handle("download-remove", (_e, id) => {
  const i = downloads.findIndex((d) => d.id === id);
  if (i >= 0 && !dlItems.has(id)) downloads.splice(i, 1);
  saveDownloads();
});
ipcMain.handle("downloads-clear", () => {
  for (let i = downloads.length - 1; i >= 0; i--) if (!dlItems.has(downloads[i].id)) downloads.splice(i, 1);
  saveDownloads();
});


// ---------- user settings (sent from the settings page) ----------
// remembered permission answers ("host|permission" -> true/false), saved between runs
const permFile = () => path.join(app.getPath("userData"), "permissions.json");
const permAnswers = new Map();
const permPending = new Map();
try { Object.entries(JSON.parse(fs.readFileSync(permFile(), "utf8"))).forEach(([k, v]) => permAnswers.set(k, !!v)); } catch (e) {}
function savePerms() { try { fs.writeFileSync(permFile(), JSON.stringify(Object.fromEntries(permAnswers))); } catch (e) {} }
const cfg = { theme: "light", uiZoom: 90, dnt: false, blockTrackers: false, httpsOnly: false, permissions: "ask", spellcheck: true, clearOnExit: false, askDownload: false, pdfDownload: true, downloadDir: "", adblock: true, adCosmetic: true, adAllow: [], safeBrowse: true };
const allSessions = new Set();
const TRACKERS = ["doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "google-analytics.com", "scorecardresearch.com", "taboola.com", "outbrain.com", "adnxs.com", "criteo.com", "hotjar.com", "quantserve.com", "moatads.com", "amazon-adsystem.com"];
const SAFE_PERMS = ["fullscreen", "clipboard-sanitized-write", "pointerLock", "window-management", "deprecated-sync-clipboard-read"];
// Malicious-site protection: abuse.ch URLhaus host list (known malware hosts), cached and refreshed daily.
const threats = new Set();
const SAFE_NEVER = ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "github.com", "githubusercontent.com", "github.io", "microsoft.com", "live.com", "office.com", "windows.net", "azure.com", "amazonaws.com", "cloudflare.com", "dropbox.com", "discord.com", "discordapp.com", "apple.com", "icloud.com", "mozilla.org", "wikipedia.org", "bit.ly"];
const isSafeHost = (h) => SAFE_NEVER.some((d) => h === d || h.endsWith("." + d));
const isThreat = (h) => threats.size > 0 && !isSafeHost(h) && threats.has(h);
async function loadThreats() {
  const f = path.join(app.getPath("userData"), "threats.txt");
  const parse = (t) => { threats.clear(); for (const l of t.split(/\r?\n/)) { if (!l || l[0] === "#") continue; const h = (l.split(/\s+/)[1] || "").toLowerCase(); if (h) threats.add(h); } };
  try { parse(fs.readFileSync(f, "utf8")); } catch (e) {}
  let fresh = false; try { fresh = Date.now() - fs.statSync(f).mtimeMs < 24 * 3600 * 1000; } catch (e) {}
  if (fresh) return;
  try {
    const r = await net.fetch("https://urlhaus.abuse.ch/downloads/hostfile/", { headers: { "User-Agent": CHROME_UA } });
    if (r.ok) { const t = await r.text(); if (t.length > 1000) { fs.writeFileSync(f, t); parse(t); } }
  } catch (e) {}
}
app.whenReady().then(() => setTimeout(loadThreats, 4000));
const filtered = new WeakSet();
function installFilters(ses) {
  if (filtered.has(ses)) return;
  filtered.add(ses);
  allSessions.add(ses);
  // network trace for Google pages -> nimbus-debug.log (shows redirects, errors and requests that never finish)
  {
    const gh = (u) => { try { return /(^|\.)(google|gstatic|youtube|googleapis)\.[a-z.]+$/i.test(new URL(u).hostname); } catch (e) { return false; } };
    const main = (d) => d.resourceType === "mainFrame" || d.resourceType === "subFrame";
    const L = (m) => { try { fs.appendFileSync(DEBUG_LOG, new Date().toISOString() + " " + m + "\n"); } catch (e) {} };
    try { ses.webRequest.onSendHeaders((d) => { if (main(d) && gh(d.url)) L("REQ " + d.resourceType + " " + d.method + " " + d.url.slice(0, 160)); }); } catch (e) {}
    try { ses.webRequest.onBeforeRedirect((d) => { if (main(d) && gh(d.url)) L("REDIRECT " + d.statusCode + " " + d.url.slice(0, 120) + " -> " + String(d.redirectURL).slice(0, 160)); }); } catch (e) {}
    try { ses.webRequest.onErrorOccurred((d) => { if (gh(d.url) && d.error !== "net::ERR_ABORTED") L("ERROR " + d.error + " " + d.resourceType + " " + d.url.slice(0, 160)); }); } catch (e) {}
    try { ses.webRequest.onCompleted((d) => { if (main(d) && gh(d.url)) L("DONE " + d.statusCode + " " + d.url.slice(0, 160)); }); } catch (e) {}
    ses.resolveProxy("https://mail.google.com/").then((r) => L("PROXY for mail.google.com = " + r)).catch(() => {});
  }
  ses.webRequest.onBeforeRequest((d, cb) => {
    try {
      const u = new URL(d.url);
      if (cfg.httpsOnly && u.protocol === "http:" && d.resourceType === "mainFrame" && !/^(localhost|127\.|\[::1\]|192\.168\.|10\.)/.test(u.hostname)) {
        u.protocol = "https:";
        return cb({ redirectURL: u.toString() });
      }
      if (cfg.safeBrowse && d.resourceType === "mainFrame" && isThreat(u.hostname)) {
        try { const h = hostOf(d.webContents); if (h) h.send("safe-block", u.hostname); } catch (e) {}
        return cb({ cancel: true });
      }
      const v = adCheck(d, u);
      if (v) return cb(v);
    } catch (e) {}
    cb({});
  });
  ses.webRequest.onBeforeSendHeaders(hdrHandler);
  // PDFs: save them instead of opening them in the viewer (setting: Download PDFs)
  ses.webRequest.onHeadersReceived((d, cb) => {
    try {
      if (cfg.pdfDownload && d.resourceType === "mainFrame" && /^https?:/i.test(d.url) && d.responseHeaders) {
        const h = d.responseHeaders;
        let ct = "";
        for (const k of Object.keys(h)) if (k.toLowerCase() === "content-type") ct = String(h[k][0] || "");
        if (/application\/pdf/i.test(ct) || (/\.pdf($|\?)/i.test(d.url) && /octet-stream/i.test(ct))) {
          for (const k of Object.keys(h)) if (k.toLowerCase() === "content-disposition") delete h[k];
          h["Content-Disposition"] = ["attachment"];
          return cb({ responseHeaders: h });
        }
      }
    } catch (e) {}
    cb({});
  });
  ses.setPermissionRequestHandler((wc, perm, cb, details) => {
    if (perm === "display-capture" && win && !win.isDestroyed() && wc === win.webContents) return cb(true); // Nimbus's own screen recorder
    if (SAFE_PERMS.includes(perm) || cfg.permissions === "allow") return cb(true);
    if (cfg.permissions === "block") return cb(false);
    let host = "This site";
    try { host = new URL(details.requestingUrl || wc.getURL()).hostname; } catch (e) {}
    const key = host + "|" + perm;
    if (permAnswers.has(key)) return cb(permAnswers.get(key)); // already answered: don't ask again
    if (permPending.has(key)) return permPending.get(key).push(cb); // already asking: wait for that answer
    permPending.set(key, [cb]);
    dialog.showMessageBox(win, { type: "question", buttons: ["Allow", "Block"], defaultId: 1, cancelId: 1, title: "Permission request", message: host + " wants to use: " + perm.replace(/-/g, " "), detail: "Your answer is remembered for this site." })
      .then((r) => r.response === 0).catch(() => false)
      .then((ok) => {
        permAnswers.set(key, ok); savePerms();
        (permPending.get(key) || []).forEach((f) => { try { f(ok); } catch (e) {} });
        permPending.delete(key);
      });
  });
  try { ses.setSpellCheckerEnabled(cfg.spellcheck); } catch (e) {}
}
// Find TVs on the local network: Chromecast / Google TV (mDNS) and DLNA TVs (SSDP). Plain UDP, no extra packages.
ipcMain.handle("cast-scan", (e) => {
  if (!fromHost(e)) return [];
  return new Promise((resolve) => {
    const found = new Map(), socks = [];
    const add = (id, o) => { if (!found.has(id)) found.set(id, o); };
    const done = () => { socks.forEach((s) => { try { s.close(); } catch (x) {} }); resolve([...found.values()]); };
    // Chromecast via mDNS
    try {
      const m = dgram.createSocket({ type: "udp4", reuseAddr: true }); socks.push(m);
      m.on("error", () => {});
      m.on("message", (buf, ri) => {
        try {
          const txt = buf.toString("latin1");
          if (txt.indexOf("_googlecast") < 0) return;
          const i = txt.indexOf("fn="); let name = "";
          if (i > 0) { const len = buf[i - 1]; name = buf.slice(i + 3, i - 1 + len + 1).toString("utf8"); }
          let model = ""; const k = txt.indexOf("md="); if (k > 0) { const len = buf[k - 1]; model = buf.slice(k + 3, k - 1 + len + 1).toString("utf8"); }
          if (name) add("cc:" + ri.address, { id: "cc:" + ri.address, kind: "chromecast", name, model, address: ri.address });
        } catch (x) {}
      });
      m.bind(0, () => {
        const q = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        "_googlecast._tcp.local".split(".").forEach((l) => { q.push(l.length); for (const c of Buffer.from(l)) q.push(c); });
        q.push(0, 0, 12, 0, 1);
        try { m.setMulticastTTL(255); m.send(Buffer.from(q), 5353, "224.0.0.251"); } catch (x) {}
      });
    } catch (x) {}
    // DLNA TVs via SSDP
    try {
      const sd = dgram.createSocket({ type: "udp4", reuseAddr: true }); socks.push(sd);
      sd.on("error", () => {});
      sd.on("message", (buf) => {
        try {
          const t = buf.toString("utf8"), loc = (t.match(/^location:\s*(.+)$/im) || [])[1];
          if (!loc || !/MediaRenderer/i.test(t)) return;
          const u = loc.trim(); if (found.has("dl:" + u)) return;
          add("dl:" + u, { id: "dl:" + u, kind: "dlna", name: "TV", model: "", address: u });
          require("http").get(u, { timeout: 2000 }, (r) => {
            let b = ""; r.on("data", (c) => { if (b.length < 60000) b += c; }); r.on("end", () => {
              const n = (b.match(/<friendlyName>([^<]+)</) || [])[1], md = (b.match(/<modelName>([^<]+)</) || [])[1];
              const o = found.get("dl:" + u); if (o && n) { o.name = n; o.model = md || ""; }
            });
          }).on("error", () => {});
        } catch (x) {}
      });
      sd.bind(0, () => {
        const msg = Buffer.from("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n");
        try { sd.send(msg, 1900, "239.255.255.250"); } catch (x) {}
      });
    } catch (x) {}
    setTimeout(done, 3500);
  });
});
// Send a video link to a TV (Chromecast / Google TV via castv2-client, DLNA via upnp-mediarenderer-client). Packages load only when used.
let castSess = null;
const castType = (u) => { const x = (String(u).split("?")[0].match(/\.([a-z0-9]+)$/i) || [])[1]; return ({ mp4: "video/mp4", m4v: "video/mp4", webm: "video/webm", mkv: "video/x-matroska", m3u8: "application/x-mpegURL", mov: "video/quicktime", mp3: "audio/mpeg", m4a: "audio/mp4" })[(x || "").toLowerCase()] || "video/mp4"; };
const castStop = () => new Promise((res) => { const c = castSess; castSess = null; if (!c) return res(); try { c.stop(res); } catch (e) { res(); } setTimeout(res, 1500); });
ipcMain.handle("cast-stop", async (e) => { if (fromHost(e)) await castStop(); return true; });
const castPlayImpl = async (dev, url, title, live, ctOver) => {
  if (!dev || typeof dev.address !== "string" || !/^https?:\/\//i.test(String(url))) return { ok: false, error: "That isn’t a video link." };
  await castStop();
  const ct = ctOver || castType(url);
  try {
    if (dev.kind === "chromecast") {
      const { Client, DefaultMediaReceiver } = require("castv2-client");
      return await new Promise((resolve) => {
        const c = new Client(); let fin = false;
        const end = (r) => { if (fin) return; fin = true; clearTimeout(to); if (!r.ok) { try { c.close(); } catch (x) {} } resolve(r); };
        const to = setTimeout(() => end({ ok: false, error: "The TV didn’t answer in time." }), live ? 45000 : 15000);
        c.on("error", (er) => end({ ok: false, error: String((er && er.message) || er) }));
        const T0 = Date.now(), L = (m) => { try { fs.appendFileSync(DEBUG_LOG, new Date().toISOString() + " cast " + m + " +" + (Date.now() - T0) + "ms\n"); } catch (x) {} };
        c.connect(dev.address, () => {
          L("connected");
          c.launch(DefaultMediaReceiver, (er, pl) => {
            L("receiver launched");
            if (er) return end({ ok: false, error: String(er.message || er) });
            pl.load({ contentId: url, contentType: ct, streamType: live ? "LIVE" : "BUFFERED", metadata: { type: 0, metadataType: 0, title: String(title || "Nimbus") } }, { autoplay: true }, (er2) => {
              L("load " + (er2 ? "failed" : "ok"));
              if (er2) return end({ ok: false, error: String(er2.message || er2) });
              castSess = { stop: (cb) => { try { pl.stop(() => { try { c.close(); } catch (x) {} cb(); }); } catch (x) { try { c.close(); } catch (y) {} cb(); } } };
              end({ ok: true });
            });
          });
        });
      });
    }
    const MR = require("upnp-mediarenderer-client");
    const cl = new MR(dev.address);
    return await new Promise((resolve) => {
      const to = setTimeout(() => resolve({ ok: false, error: "The TV didn’t answer." }), 15000);
      cl.on("error", () => {});
      cl.load(url, { autoplay: true, contentType: ct, metadata: { title: String(title || "Nimbus"), type: "video" } }, (er) => {
        clearTimeout(to);
        if (er) return resolve({ ok: false, error: String(er.message || er) });
        castSess = { stop: (cb) => { try { cl.stop(() => cb()); } catch (x) { cb(); } } };
        resolve({ ok: true });
      });
    });
  } catch (er) {
    return { ok: false, error: /Cannot find module/.test(String(er && er.message)) ? "Missing packages. Run: npm install castv2-client upnp-mediarenderer-client" : String((er && er.message) || er) };
  }
};
ipcMain.handle("cast-play", async (e, dev, url, title) => (fromHost(e) ? castPlayImpl(dev, url, title, false) : { ok: false, error: "Not allowed." }));

// Mirror the Nimbus window to a Chromecast: the app records its own window and Nimbus streams it over a small local web server.
let castMirrorPending = false, castMirror = null;
const castLocalIp = (target) => {
  const ifs = osmod.networkInterfaces(), pre = String(target).split(".").slice(0, 3).join(".") + ".";
  let any = null;
  for (const k of Object.keys(ifs)) for (const a of ifs[k] || []) if (a.family === "IPv4" && !a.internal) { if (a.address.startsWith(pre)) return a.address; any = any || a.address; }
  return any;
};
const castMirrorClose = () => { const m = castMirror; castMirror = null; if (!m) return; try { if (m.res) m.res.end(); } catch (x) {} try { m.server.close(); } catch (x) {} };
ipcMain.handle("cast-mirror-prep", (e) => { if (!fromHost(e)) return false; castMirrorPending = true; setTimeout(() => { castMirrorPending = false; }, 15000); return true; });
ipcMain.handle("cast-mirror-stop", async (e) => { if (!fromHost(e)) return false; castMirrorPending = false; await castStop(); castMirrorClose(); return true; });
ipcMain.handle("cast-mirror-start", async (e, dev, mime) => {
  if (!fromHost(e) || !dev || typeof dev.address !== "string") return { ok: false, error: "Not allowed." };
  await castStop(); castMirrorClose();
  const ip = castLocalIp(dev.address);
  if (!ip) return { ok: false, error: "Couldn’t find this computer’s network address." };
  const sender = e.sender, ct = mime === "video/mp4" ? "video/mp4" : "video/webm", ext = ct === "video/mp4" ? "mp4" : "webm";
  const m = { res: null, server: null };
  m.server = require("http").createServer((req, res) => {
    if (!/^\/live\./.test(req.url || "")) { res.writeHead(404); return res.end(); }
    try { fs.appendFileSync(DEBUG_LOG, new Date().toISOString() + " cast request " + req.method + " " + (req.headers.range || "") + "\n"); } catch (x) {}
    const head = { "Content-Type": ct, "Cache-Control": "no-cache, no-store", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Range", "Connection": "keep-alive" };
    if (req.method === "OPTIONS") { res.writeHead(204, head); return res.end(); }
    if (req.method === "HEAD") { res.writeHead(200, head); return res.end(); }
    res.writeHead(200, head);
    if (m.res) { try { m.res.end(); } catch (x) {} }
    m.res = res;
    res.on("close", () => { if (m.res === res) m.res = null; });
    try { sender.send("cast-begin"); } catch (x) {}   // the app starts a fresh recording so this connection gets the video header
  });
  castMirror = m;
  const port = await new Promise((resolve) => { m.server.on("error", () => resolve(0)); m.server.listen(0, "0.0.0.0", () => resolve(m.server.address().port)); });
  if (!port) { castMirrorClose(); return { ok: false, error: "Couldn’t start the local stream." }; }
  const r = await castPlayImpl(dev, "http://" + ip + ":" + port + "/live." + ext, "Nimbus", true, ct);
  if (!r.ok) castMirrorClose();
  return r;
});
ipcMain.on("cast-chunk", (e, buf) => {
  if (!castMirror || !castMirror.res || !fromHost(e)) return;
  try { const b = Buffer.from(buf); if (castMirror.res.writableLength < 12e6) castMirror.res.write(b); } catch (x) {}
});

// Screen recorder: asks what to record, then hands that source to the app window's getDisplayMedia().
function hookCast(ses) {
  try {
    ses.setDisplayMediaRequestHandler(async (request, callback) => {
      try {
        let fromApp = false;
        try { fromApp = !!win && !win.isDestroyed() && webContents.fromFrame(request.frame) === win.webContents; } catch (e) {}
        if (!fromApp) return callback({}); // only Nimbus's own recorder, never a website
        if (castMirrorPending) {
          castMirrorPending = false;
          const wid = win.getMediaSourceId(), ws = await desktopCapturer.getSources({ types: ["window"], thumbnailSize: { width: 0, height: 0 } });
          const wsrc = ws.find((x) => x.id === wid);
          return callback(wsrc ? { video: wsrc } : {});
        }
        const r = await dialog.showMessageBox(win, { type: "question", buttons: ["Nimbus window", "Whole screen", "Cancel"], defaultId: 0, cancelId: 2, title: "Record screen", message: "What do you want to record?", detail: "The recording is saved to your Downloads folder when you stop.", checkboxLabel: "Include computer sound", checkboxChecked: false });
        if (r.response === 2) return callback({});
        const srcs = await desktopCapturer.getSources({ types: [r.response === 0 ? "window" : "screen"], thumbnailSize: { width: 0, height: 0 } });
        let src = null;
        if (r.response === 0) { const id = win.getMediaSourceId(); src = srcs.find((x) => x.id === id) || null; }
        else { const d = screen.getDisplayNearestPoint(win.getBounds()); src = srcs.find((x) => String(x.display_id) === String(d.id)) || srcs[0] || null; }
        if (!src) return callback({});
        const out = { video: src };
        if (r.checkboxChecked && process.platform === "win32") out.audio = "loopback";
        callback(out);
      } catch (e) { try { callback({}); } catch (x) {} }
    });
  } catch (e) {}
}
function applyCfg() {
  nativeTheme.themeSource = cfg.theme === "dark" ? "dark" : cfg.theme === "system" ? "system" : "light";
  allSessions.forEach((s) => { try { s.setSpellCheckerEnabled(cfg.spellcheck); } catch (e) {} });
  if (win && !win.isDestroyed()) win.webContents.setZoomFactor(Math.max(0.5, Math.min(2, cfg.uiZoom / 100)));
}
ipcMain.handle("devtools-app", () => { if (win && !win.isDestroyed()) win.webContents.toggleDevTools(); });
ipcMain.handle("settings-apply", (_e, c) => {
  Object.keys(cfg).forEach((k) => { if (c && k in c && typeof c[k] === typeof cfg[k]) cfg[k] = c[k]; });
  applyCfg();
  return true;
});
ipcMain.handle("choose-folder", async () => {
  const r = await dialog.showOpenDialog(win, { properties: ["openDirectory", "createDirectory"] });
  return r.canceled ? null : r.filePaths[0];
});
ipcMain.handle("open-folder", (_e, dir) => shell.openPath(dir && fs.existsSync(dir) ? dir : app.getPath("downloads")));
ipcMain.handle("clear-data", async (_e, o) => {
  const ses = session.fromPartition("persist:browser");
  if (o && o.cookies) await ses.clearStorageData();
  if (o && o.cache) await ses.clearCache();
  return true;
});
// Update check: newest castlabs Electron release vs the one running
ipcMain.handle("update-check", async () => {
  const ver = (t) => { const m = /(\d+)\.(\d+)\.(\d+)/.exec(String(t)); return m ? [+m[1], +m[2], +m[3]] : null; };
  const gt = (a, b) => { for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i]; return false; };
  try {
    const r = await net.fetch("https://api.github.com/repos/castlabs/electron-releases/releases?per_page=40", { headers: { "User-Agent": "Nimbus", Accept: "application/vnd.github+json" } });
    if (!r.ok) return null;
    const list = await r.json();
    let best = null;
    for (const x of list) { if (x.prerelease || x.draft || !/wvcus/.test(x.tag_name || "")) continue; const v = ver(x.tag_name); if (v && (!best || gt(v, best.v))) best = { v, tag: x.tag_name }; }
    const cur = ver(process.versions.electron);
    if (!best || !cur) return null;
    return { current: cur.join("."), latest: best.v.join("."), newer: gt(best.v, cur) };
  } catch (e) { return null; }
});
ipcMain.handle("about-info", () => ({ profile: PROFILE || "Default", version: app.getVersion(), chrome: process.versions.chrome, electron: process.versions.electron, platform: process.platform + " " + process.arch, userData: app.getPath("userData") }));

// ---------- ad blocker: EasyList + EasyPrivacy + uBlock filter lists (network blocking, page cleanup, YouTube) ----------
let AB = null;
try { AB = require("@ghostery/adblocker"); } catch (e) { console.log("Ad blocker engine not installed (run npm install):", e && e.message); }
const adFile = () => path.join(app.getPath("userData"), "adblock-engine.bin");
const adMetaFile = () => path.join(app.getPath("userData"), "adblock-meta.json");
const ad = { engine: null, rules: 0, updated: 0, updating: false, error: "", blocked: 0 };
const AD_MAX_AGE = 3 * 86400000;
// sign-in pages are never filtered, so "Continue with Google" and similar logins can't be broken by a filter list
const AD_NEVER = ["google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "ggpht.com", "youtube.com", "ytimg.com", "googlevideo.com", "openai.com", "chatgpt.com", "oaistatic.com", "auth0.com", "challenges.cloudflare.com", "accounts.google.com", "accounts.youtube.com", "login.microsoftonline.com", "login.live.com", "appleid.apple.com", "github.com"];
// hosts where the ad blocker produced a blank page: auto-added (see blank-page check below), saved between runs
const healFile = () => path.join(app.getPath("userData"), "adheal.json");
const adHealed = new Set();
try { JSON.parse(fs.readFileSync(healFile(), "utf8")).forEach((h) => adHealed.add(h)); } catch (e) {}
const saveHeal = () => { try { fs.writeFileSync(healFile(), JSON.stringify([...adHealed])); } catch (e) {} };
const adHostAllowed = (h) => adHealed.has(h) || [...adHealed].some((a) => h.endsWith("." + a)) || AD_NEVER.some((a) => h === a || h.endsWith("." + a)) || (cfg.adAllow || []).some((a) => typeof a === "string" && a && (h === a || h.endsWith("." + a)));
function adInit() {
  if (!AB) return;
  let meta = {};
  try { meta = JSON.parse(fs.readFileSync(adMetaFile(), "utf8")); } catch (e) {}
  try { ad.engine = AB.FiltersEngine.deserialize(fs.readFileSync(adFile())); ad.updated = +meta.updated || 0; ad.rules = +meta.rules || 0; }
  catch (e) { ad.engine = null; }
  if (!ad.engine) { // first run / offline: a small built-in list so something is blocked straight away
    try { ad.engine = AB.FiltersEngine.parse(TRACKERS.map((h) => "||" + h + "^").join("\n")); ad.rules = TRACKERS.length; } catch (e) {}
  }
  const maybe = () => { if (Date.now() - ad.updated > AD_MAX_AGE) adUpdate(); };
  setTimeout(maybe, 6000);
  setInterval(maybe, 6 * 3600000);
}
async function adUpdate() {
  if (!AB) return { ok: false, error: "The ad blocker engine isn't installed. Run fix-and-run.bat again (it runs npm install)." };
  if (ad.updating) return { ok: false, error: "Already updating." };
  ad.updating = true; ad.error = "";
  try {
    const f = (u, o) => net.fetch(u, o);
    const texts = [];
    await Promise.all((AB.adsAndTrackingLists || []).map(async (u) => {
      try { const r = await diagTimed(() => net.fetch(u), 60000); if (r.ok) { const t = await r.text(); if (t.length > 500) texts.push(t); } } catch (e) {}
    }));
    if (texts.length < 3) throw new Error("Couldn't download the filter lists. Check your internet connection or turn the proxy off, then try again.");
    const all = texts.join("\n");
    const engine = AB.FiltersEngine.parse(all, { loadCosmeticFilters: true, loadNetworkFilters: true });
    try { const res = await diagTimed(() => AB.fetchResources(f), 30000); if (res) engine.updateResources(res, "" + res.length); } catch (e) {} // scriptlets (used for YouTube ads)
    ad.engine = engine;
    ad.rules = all.split("\n").reduce((n, l) => n + (l && l[0] !== "!" && l[0] !== "[" ? 1 : 0), 0);
    ad.updated = Date.now();
    try { fs.writeFileSync(adFile(), Buffer.from(engine.serialize())); fs.writeFileSync(adMetaFile(), JSON.stringify({ updated: ad.updated, rules: ad.rules })); } catch (e) {}
    return { ok: true, rules: ad.rules };
  } catch (e) {
    ad.error = String((e && e.message) || e);
    return { ok: false, error: ad.error };
  } finally { ad.updating = false; }
}
// returns a webRequest answer ({cancel} / {redirectURL}) or null to let the request through
function adCheck(d, u) {
  if (!cfg.adblock && !cfg.blockTrackers) return null;
  if (d.resourceType === "mainFrame" || !/^https?:$/.test(u.protocol)) return null;
  let src = "";
  try { const wc = d.webContents; if (wc && !wc.isDestroyed()) src = wc.getURL(); } catch (e) {}
  if (!src) src = d.referrer || "";
  if (!/^https?:\/\//i.test(src)) return null; // the browser's own window is never filtered
  try { if (adHostAllowed(new URL(src).hostname)) return null; } catch (e) { return null; }
  if (AB && ad.engine && cfg.adblock) {
    try {
      const r = ad.engine.match(AB.Request.fromRawDetails({ url: d.url, type: d.resourceType, sourceUrl: src }));
      if (r && r.match) { ad.blocked++; return r.redirect && r.redirect.dataUrl ? { redirectURL: r.redirect.dataUrl } : { cancel: true }; }
    } catch (e) {}
    return null;
  }
  const h = u.hostname; // engine unavailable: fall back to the short built-in list
  if (TRACKERS.some((t) => h === t || h.endsWith("." + t))) { ad.blocked++; return { cancel: true }; }
  return null;
}
// cosmetic filtering: hides ad boxes, and injects scriptlets (YouTube etc). Called from the page's preload.
// a hiding rule whose target is <html>/<body> (or a page root) turns the whole page blank, so those are dropped
function safeStyles(css) {
  if (!css) return "";
  const bad = /(^|[\s>+~])(html|body|#root|#app|#__next|#__nuxt|#main|main)(?![\w-])([.#:\[][^\s>+~]*)?$/i;
  return css.split("}").map((blk) => {
    const i = blk.indexOf("{");
    if (i < 0) return "";
    const sels = blk.slice(0, i).split(",").map((x) => x.trim()).filter((x) => x && !bad.test(x));
    return sels.length ? sels.join(",") + blk.slice(i) + "}" : "";
  }).join("\n");
}
function adCosmetic(url, dom) {
  if (!AB || !ad.engine || !cfg.adblock || !cfg.adCosmetic) return null;
  try {
    if (!/^https?:\/\//i.test(url)) return null;
    const r = AB.Request.fromRawDetails({ url });
    if (adHostAllowed(r.hostname)) return null;
    const lim = (a) => (Array.isArray(a) ? a.slice(0, 1500).map((x) => String(x).slice(0, 300)) : []);
    const c = ad.engine.getCosmeticsFilters({
      url, hostname: r.hostname, domain: r.domain || r.hostname,
      classes: dom ? lim(dom.classes) : [], ids: dom ? lim(dom.ids) : [], hrefs: dom ? lim(dom.hrefs) : [],
      getBaseRules: !dom, getInjectionRules: !dom, getExtendedRules: false, getRulesFromDOM: !!dom, getRulesFromHostname: !dom,
    });
    return { styles: safeStyles(c.styles || ""), scripts: dom || !/(^|\.)(youtube\.com|youtu\.be)$/.test(r.hostname) ? [] : (c.scripts || []) };
  } catch (e) { return null; }
}
const fromGuest = (e) => { try { return e.sender.getType() === "webview"; } catch (x) { return false; } };
ipcMain.on("ad-base", (e, url) => { e.returnValue = fromGuest(e) ? adCosmetic(String(url || ""), null) : null; });
ipcMain.handle("ad-dom", (e, dom) => (fromGuest(e) ? adCosmetic(e.sender.getURL(), dom) : null));
ipcMain.handle("ad-status", (e) => (fromHost(e) ? { available: !!AB, enabled: !!cfg.adblock, rules: ad.rules, updated: ad.updated, updating: ad.updating, error: ad.error, blocked: ad.blocked } : null));
ipcMain.handle("ad-update", async (e) => (fromHost(e) ? adUpdate() : { ok: false }));

// ---------- task manager + diagnostics ----------
ipcMain.handle("task-metrics", (e, ids) => {
  const procs = app.getAppMetrics().map((p) => ({
    pid: p.pid, type: p.type, name: p.name || "",
    cpu: Math.round(((p.cpu && p.cpu.percentCPUUsage) || 0) * 10) / 10,
    mem: (p.memory && p.memory.workingSetSize) || 0, // KB
  }));
  const map = {};
  (Array.isArray(ids) ? ids : []).forEach((id) => { try { const wc = webContents.fromId(id); if (wc && !wc.isDestroyed()) map[id] = wc.getOSProcessId(); } catch (x) {} });
  let ui = 0; try { ui = e.sender.getOSProcessId(); } catch (x) {}
  const os = require("os");
  return { procs, map, ui, total: os.totalmem(), free: os.freemem() };
});
ipcMain.handle("app-restart", () => { app.relaunch(); app.exit(0); });
const diagTimed = (fn, ms) => Promise.race([Promise.resolve().then(fn), new Promise((_, rej) => setTimeout(() => rej(new Error("timed out")), ms))]);
const diagGB = (b) => (b / 1073741824).toFixed(1) + " GB";
ipcMain.handle("diag-run", async () => {
  const out = [];
  const add = (id, title, status, detail, fix) => out.push({ id, title, status, detail, fix: fix || "" });
  const os = require("os");
  const ses = session.fromPartition("persist:browser");
  // internet + clock
  let skew = null;
  try {
    const t0 = Date.now();
    const r = await diagTimed(() => (ses.fetch ? ses.fetch("https://www.gstatic.com/generate_204", { cache: "no-store" }) : net.fetch("https://www.gstatic.com/generate_204")), 8000);
    const ms = Date.now() - t0;
    const d = r.headers.get("date"); if (d) skew = Math.round((Date.parse(d) - Date.now()) / 1000);
    add("net", "Internet connection", ms > 2500 ? "warn" : "ok", "Reached the internet in " + ms + " ms" + (ms > 2500 ? " (slow). Try the cache, a different network or turning the proxy off." : "."), "");
  } catch (e) {
    add("net", "Internet connection", "fail", "Couldn’t reach the internet: " + ((e && e.message) || e) + ".", proxy.enabled ? "proxy" : "");
  }
  // DNS
  try {
    const t0 = Date.now();
    await diagTimed(() => require("dns").promises.lookup("example.com"), 6000);
    const ms = Date.now() - t0;
    add("dns", "DNS lookup", ms > 1500 ? "warn" : "ok", "Resolved a name in " + ms + " ms" + (ms > 1500 ? " (slow). Your DNS server may be struggling." : "."), "");
  } catch (e) {
    add("dns", "DNS lookup", "fail", "Couldn’t resolve a website name (" + ((e && e.message) || e) + "). Check your network, VPN or DNS settings.", "");
  }
  // clock
  if (skew !== null) {
    const a = Math.abs(skew);
    add("clock", "Computer clock", a > 120 ? "warn" : "ok", a > 120 ? "Your clock is off by about " + Math.round(a / 60) + " min. This causes certificate errors on many sites. Fix the date and time in Windows." : "Clock matches the internet time.", "");
  }
  // proxy
  if (proxy.enabled) {
    try {
      await diagTimed(() => new Promise((res, rej) => { const s = require("net").connect({ host: proxy.host, port: +proxy.port }, () => { s.destroy(); res(); }); s.on("error", rej); }), 4000);
      add("proxy", "Proxy", "ok", "Using a " + proxy.type + " proxy at " + proxy.host + ":" + proxy.port + " and it answers.", "");
    } catch (e) {
      add("proxy", "Proxy", "fail", "The proxy at " + proxy.host + ":" + proxy.port + " isn’t answering. Pages won’t load until it is fixed or turned off.", "proxy");
    }
  } else add("proxy", "Proxy", "ok", "No proxy in use.", "");
  // GPU
  try {
    const g = app.getGPUFeatureStatus();
    const bad = ["gpu_compositing", "webgl", "webgl2", "rasterization", "video_decode"].filter((k) => g && g[k] && !String(g[k]).startsWith("enabled"));
    add("gpu", "Graphics acceleration", bad.length ? "warn" : "ok", bad.length ? "Limited: " + bad.map((k) => k + " (" + g[k] + ")").join(", ") + ". Update your graphics driver, then restart." : "Hardware acceleration is working.", bad.length ? "restart" : "");
  } catch (e) { add("gpu", "Graphics acceleration", "info", "Couldn’t read the graphics status.", ""); }
  // Widevine
  try {
    if (typeof components !== "undefined" && components && components.status) {
      const vals = Object.values(components.status() || {});
      const ready = vals.some((v) => v && (v.status === "ready" || v.version));
      add("drm", "Protected video (Widevine)", ready ? "ok" : "warn", ready ? "Installed and ready." : "Not installed yet. It downloads the first time a protected video plays; restart if it never does.", ready ? "" : "restart");
    } else add("drm", "Protected video (Widevine)", "info", "Not available in this Electron build.", "");
  } catch (e) { add("drm", "Protected video (Widevine)", "info", "Couldn’t read its status.", ""); }
  // memory
  try {
    const free = os.freemem(), total = os.totalmem(), pct = free / total;
    const used = app.getAppMetrics().reduce((s, p) => s + ((p.memory && p.memory.workingSetSize) || 0), 0) * 1024;
    add("mem", "Computer memory", pct < 0.1 ? "warn" : "ok", diagGB(free) + " free of " + diagGB(total) + (pct < 0.1 ? ". Memory is running low; close heavy tabs." : "."), pct < 0.1 ? "tasks" : "");
    add("appmem", "Browser memory use", used > 3 * 1073741824 ? "warn" : "ok", "Nimbus is using " + diagGB(used) + " across all its processes" + (used > 3 * 1073741824 ? ". Open the task manager and end the heaviest tabs." : "."), used > 3 * 1073741824 ? "tasks" : "");
  } catch (e) {}
  // disk
  try {
    if (fs.statfsSync) {
      const s = fs.statfsSync(app.getPath("userData")), free = s.bavail * s.bsize;
      add("disk", "Disk space", free < 1073741824 ? "fail" : free < 3 * 1073741824 ? "warn" : "ok", diagGB(free) + " free where Nimbus keeps its data" + (free < 3 * 1073741824 ? ". Low space can break saving and downloads." : "."), "");
    }
  } catch (e) {}
  // cache
  try {
    const c = await diagTimed(() => ses.getCacheSize(), 5000);
    add("cache", "Cache", c > 1073741824 ? "warn" : "ok", "Cache size is " + diagGB(c) + (c > 1073741824 ? ". Clearing it can fix odd page problems." : "."), c > 1073741824 ? "cache" : "");
  } catch (e) {}
  // data folder + downloads folder
  try { fs.accessSync(app.getPath("userData"), fs.constants.W_OK); add("data", "Profile folder", "ok", "Nimbus can save your settings and data.", ""); }
  catch (e) { add("data", "Profile folder", "fail", "Nimbus can’t write to " + app.getPath("userData") + ". Settings and passwords won’t save.", ""); }
  try {
    const dir = cfg.downloadDir || app.getPath("downloads");
    fs.accessSync(dir, fs.constants.W_OK);
    add("dl", "Downloads folder", "ok", dir, "");
  } catch (e) { add("dl", "Downloads folder", "fail", "Can’t save to the downloads folder. Choose another in Settings.", "settings"); }
  // extensions
  try {
    const miss = (extSaved || []).filter((x) => !fs.existsSync(x.path));
    if (miss.length) add("ext", "Extensions", "warn", miss.length + " saved extension folder(s) no longer exist: " + miss.map((x) => x.path).join(", "), "settings");
    else add("ext", "Extensions", "ok", (extSaved || []).length + " saved, all folders found.", "");
  } catch (e) {}
  add("ver", "Versions", "info", "Nimbus " + app.getVersion() + " · Electron " + process.versions.electron + " · Chromium " + process.versions.chrome + " · " + process.platform + " " + process.arch, "");
  return out;
});
let quitting = false;
app.on("before-quit", async (e) => {
  if (cfg.clearOnExit && !quitting) {
    e.preventDefault();
    quitting = true;
    try { const s = session.fromPartition("persist:browser"); await s.clearStorageData(); await s.clearCache(); } catch (x) {}
    app.quit();
  }
});

const partitions = new Set();
const proxied = new WeakSet();
// Chromium can't log in to a SOCKS5 server by itself, but most VPN providers need a username and password.
// So for SOCKS5 with a login we run a tiny relay on this computer (127.0.0.1 only) that does the login for it.
let relayP = null;
function startRelay() {
  if (relayP) return relayP;
  relayP = new Promise((resolve, reject) => {
    const nn = require("net");
    const srv = nn.createServer((c) => {
      let up = null;
      const kill = () => { try { c.destroy(); } catch (e) {} try { up && up.destroy(); } catch (e) {} };
      const fail = (code) => { try { c.end(Buffer.from([5, code || 1, 0, 1, 0, 0, 0, 0, 0, 0])); } catch (e) {} try { up && up.destroy(); } catch (e) {} };
      c.on("error", kill); c.on("close", kill);
      c.once("data", (g) => {
        if (g[0] !== 5) return c.destroy();
        c.write(Buffer.from([5, 0]));
        c.once("data", (req) => {
          c.pause();
          if (req[0] !== 5 || req[1] !== 1) return fail(7); // only CONNECT is supported
          const hasAuth = !!proxy.user;
          up = nn.connect(+proxy.port, proxy.host);
          up.setTimeout(25000, () => fail(4));
          up.on("error", () => fail(1)); up.on("close", kill);
          up.once("connect", () => up.write(Buffer.from(hasAuth ? [5, 2, 0, 2] : [5, 1, 0])));
          up.once("data", (m) => {
            if (m[0] !== 5 || m[1] === 0xff) return fail(1);
            const go = () => {
              up.once("data", (rep) => {
                up.pause(); up.setTimeout(0);
                c.write(rep);
                if (rep[1] !== 0) return c.end();
                up.pipe(c); c.pipe(up); up.resume(); c.resume();
              });
              up.write(req);
            };
            if (m[1] === 2) {
              const u = Buffer.from(proxy.user || "").subarray(0, 255), p = Buffer.from(proxy.pass || "").subarray(0, 255);
              up.write(Buffer.concat([Buffer.from([1, u.length]), u, Buffer.from([p.length]), p]));
              up.once("data", (a) => { if (a[1] !== 0) return fail(2); go(); });
            } else go();
          });
        });
      });
    });
    srv.on("error", (e) => { relayP = null; reject(e); });
    srv.listen(0, "127.0.0.1", () => resolve(srv.address().port));
  });
  return relayP;
}
async function proxyRules() {
  if (!(proxy.enabled && proxy.host && proxy.port)) return "";
  if (proxy.type === "socks5" && proxy.user) return "socks5://127.0.0.1:" + (await startRelay());
  return `${proxy.type}://${proxy.host}:${proxy.port}`;
}
const PROXY_BYPASS = "localhost;127.0.0.1;[::1];<local>";
async function applyProxy(ses, drop) {
  const rules = await proxyRules();
  if (rules) {
    proxied.add(ses);
    await ses.setProxy({ proxyRules: rules, proxyBypassRules: PROXY_BYPASS });
  } else if (proxied.has(ses)) { // proxy off: only reset sessions we previously pointed at a proxy
    proxied.delete(ses);
    await ses.setProxy({ mode: "system" });
  } else return;
  if (drop) { try { await ses.closeAllConnections(); } catch (e) {} } // so old open connections can't keep using the old route
}
// don't let WebRTC reveal the real IP address while a proxy / VPN is on
const rtcPolicy = () => (proxy.enabled ? "disable_non_proxied_udp" : "default");
function applyRtc() { for (const wc of webContents.getAllWebContents()) { try { if (wc.getType() === "webview") wc.setWebRTCIPHandlingPolicy(rtcPolicy()); } catch (e) {} } }
function parseProxyLink(t) {
  const m = String(t || "").trim().match(/^(?:(socks5h?|socks|https?):\/\/)?(?:([^:@\/\s]*)(?::([^@\/\s]*))?@)?(\[[^\]]+\]|[^:\/\s]+):(\d{1,5})\/?$/i);
  if (!m) return null;
  const sc = (m[1] || "socks5").toLowerCase();
  const type = sc.startsWith("socks") ? "socks5" : sc === "https" ? "https" : "http";
  const dec = (x) => { try { return decodeURIComponent(x || ""); } catch (e) { return x || ""; } };
  return { type, host: m[4], port: m[5], user: dec(m[2]), pass: dec(m[3]) };
}
function sessionFor(name) {
  partitions.add(name);
  const ses = session.fromPartition(name);
  ensureNova(ses);
  hookDownloads(ses);
  installFilters(ses);
  try { ses.setPreloads([path.join(__dirname, "webview-preload.js")]); } catch (e) {}
  return ses;
}

ipcMain.handle("prepare-session", async (_e, name) => {
  const ses = sessionFor(name);
  if (name === "persist:browser") await extInit(); // load saved extensions before the first page
  await applyProxy(ses);
});
ipcMain.handle("clear-partition", async (_e, name) => {
  try {
    const ses = sessionFor(name);
    await ses.clearStorageData();
    await ses.clearCache();
  } catch (e) {}
  partitions.delete(name);
});
ipcMain.handle("proxy-get", () => publicProxy());
ipcMain.handle("proxy-set", async (_e, c) => {
  c = c || {};
  const link = c.link ? parseProxyLink(c.link) : null;
  if (c.link && !link) return { ok: false, error: "That doesn't look like a proxy link. Use something like socks5://user:pass@host:1080" };
  const src = link ? { ...c, ...link } : c;
  const type = ["socks5", "http", "https"].includes(src.type) ? src.type : "socks5";
  const host = String(src.host || "").trim();
  const port = String(src.port || "").trim();
  if (src.enabled) {
    if (!host) return { ok: false, error: "Enter a server address." };
    if (!/^\d+$/.test(port) || +port < 1 || +port > 65535) return { ok: false, error: "Enter a valid port (1-65535)." };
  }
  const prev = proxy;
  proxy = {
    enabled: !!src.enabled,
    type,
    host,
    port,
    user: String(src.user || "").trim(),
    pass: src.pass ? String(src.pass) : (link ? "" : proxy.pass),
  };
  if (!proxy.user) proxy.pass = "";
  try {
    await applyProxy(session.defaultSession, true);
    for (const p of partitions) await applyProxy(session.fromPartition(p), true);
  } catch (e) {
    proxy = prev;
    return { ok: false, error: "Couldn't apply the proxy: " + ((e && e.message) || e) };
  }
  saveProxy();
  applyRtc();
  return publicProxy();
});
// Does the proxy really work? Compare the IP address a site sees through the proxy with the real one.
ipcMain.handle("proxy-test", async (e) => {
  if (!fromHost(e)) return { ok: false, error: "Not allowed." };
  const out = { ok: false, enabled: !!proxy.enabled };
  const ses = sessionFor("persist:browser");
  try { await applyProxy(ses, false); } catch (x) {}
  const direct = session.fromPartition("nimbus-direct-test");
  try { await direct.setProxy({ mode: "direct" }); } catch (x) {}
  const getIp = async (s) => {
    const r = await diagTimed(() => s.fetch("https://api.ipify.org?format=json", { cache: "no-store" }), 15000);
    const j = await r.json(); return String(j.ip || "");
  };
  const t0 = Date.now();
  try { out.ip = await getIp(ses); out.ms = Date.now() - t0; out.ok = !!out.ip; }
  catch (x) {
    const m = String((x && x.message) || x);
    out.error = proxy.enabled
      ? "Couldn't get online through " + proxy.type + "://" + proxy.host + ":" + proxy.port + (/ERR_PROXY|SOCKS|TUNNEL|REFUSED|RESET/i.test(m) ? ". The server refused the connection, is not running, or the username or password is wrong." : ". " + m)
      : "Couldn't get online: " + m;
  }
  try { out.directIp = await getIp(direct); } catch (x) {}
  out.changed = !!(out.ok && out.directIp && out.ip !== out.directIp);
  return out;
});
ipcMain.handle("readability-src", () => {
  // look in vendor/ first, then next to main.js; accept either capitalisation
  for (const f of ["vendor/Readability.js", "vendor/readability.js", "Readability.js", "readability.js"]) {
    try { return fs.readFileSync(path.join(__dirname, f), "utf8"); } catch (e) {}
  }
  return "";
});

// ---------- extensions library ----------
// Every extension you add is copied into Nimbus's own library folder, so it keeps working even if you move or delete the original.
// You can add one from an unpacked folder, a .crx / .zip file, or the Chrome Web Store (link or ID).
let extractZip = null;
try { extractZip = require("extract-zip"); } catch (e) {}
const extFile = () => path.join(app.getPath("userData"), "extensions.json");
const EXT_DIR = () => path.join(app.getPath("userData"), "Extension Library");
let extSaved = []; // [{ path, enabled, source: "store"|"folder"|"file"|"linked", storeId, added }]
try { const a = JSON.parse(fs.readFileSync(extFile(), "utf8")); if (Array.isArray(a)) extSaved = a.filter((x) => x && typeof x.path === "string"); } catch (e) {}
const saveExt = () => { try { fs.writeFileSync(extFile(), JSON.stringify(extSaved)); } catch (e) {} };
const extApi = () => { const s = session.fromPartition("persist:browser"); return s.extensions || s; };
const extLoaded = new Map(); // folder -> loaded extension
const extErrors = new Map(); // folder -> error text
const inLib = (p) => { const rel = path.relative(EXT_DIR(), p); return !!rel && !rel.startsWith("..") && !path.isAbsolute(rel); };
async function extLoad(p) {
  if (extLoaded.has(p)) return extLoaded.get(p);
  const e = await extApi().loadExtension(p, { allowFileAccess: true });
  extLoaded.set(p, e);
  extErrors.delete(p);
  return e;
}
async function extUnload(p) {
  const e = extLoaded.get(p);
  if (e) { try { await extApi().removeExtension(e.id); } catch (x) {} extLoaded.delete(p); }
}
let extReady = null;
function extInit() {
  if (!extReady) extReady = (async () => {
    for (const x of extSaved) if (x.enabled !== false) { try { await extLoad(x.path); } catch (e) { extErrors.set(x.path, String((e && e.message) || e)); } }
  })();
  return extReady;
}
function readManifest(dir) { try { return JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8").replace(/^﻿/, "")); } catch (e) { return null; } }
function localize(dir, m, str) { // turns "__MSG_extName__" into the real text
  if (typeof str !== "string") return "";
  const k = str.match(/^__MSG_(.+)__$/);
  if (!k) return str;
  for (const l of [m.default_locale, "en", "en_US", "en_GB"].filter(Boolean)) {
    try {
      const j = JSON.parse(fs.readFileSync(path.join(dir, "_locales", l, "messages.json"), "utf8").replace(/^﻿/, ""));
      for (const key of Object.keys(j)) if (key.toLowerCase() === k[1].toLowerCase() && j[key] && j[key].message) return j[key].message;
    } catch (e) {}
  }
  return str;
}
function extIcon(dir, m) {
  try {
    const ic = m.icons || (m.action && m.action.default_icon) || (m.browser_action && m.browser_action.default_icon);
    if (!ic) return "";
    const rel = typeof ic === "string" ? ic : (() => { const ks = Object.keys(ic).map(Number).filter((n) => n > 0).sort((a, b) => a - b); const k = ks.find((n) => n >= 48) || ks[ks.length - 1]; return ic[k]; })();
    if (!rel) return "";
    const f = path.resolve(dir, rel);
    if (path.relative(dir, f).startsWith("..")) return "";
    const buf = fs.readFileSync(f);
    if (buf.length > 300000) return "";
    const ext = path.extname(f).toLowerCase();
    const mime = ext === ".svg" ? "image/svg+xml" : ext === ".jpg" || ext === ".jpeg" ? "image/jpeg" : ext === ".webp" ? "image/webp" : "image/png";
    return "data:" + mime + ";base64," + buf.toString("base64");
  } catch (e) { return ""; }
}
function extMeta(x) {
  const m = readManifest(x.path);
  const e = extLoaded.get(x.path);
  return {
    path: x.path,
    enabled: x.enabled !== false,
    name: (m && localize(x.path, m, m.name)) || (e && e.name) || path.basename(x.path),
    version: (m && m.version) || (e && e.version) || "",
    description: m ? localize(x.path, m, m.description) : "",
    icon: m ? extIcon(x.path, m) : "",
    source: x.source || "linked",
    storeId: x.storeId || "",
    linked: !inLib(x.path),
    mv: (m && m.manifest_version) || 0,
    added: x.added || 0,
    error: extErrors.get(x.path) || (m ? "" : "This extension's folder or manifest.json is missing."),
  };
}
const extSlug = (t) => String(t || "ext").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) || "ext";
const verCmp = (a, b) => { const x = String(a || "0").split(".").map(Number), y = String(b || "0").split(".").map(Number); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d > 0 ? 1 : -1; } return 0; };
function manifestRoot(dir) { // a .zip often wraps everything in one folder
  if (fs.existsSync(path.join(dir, "manifest.json"))) return dir;
  let subs = []; try { subs = fs.readdirSync(dir, { withFileTypes: true }).filter((d) => d.isDirectory() && d.name !== "__MACOSX"); } catch (e) {}
  for (const d of subs) if (fs.existsSync(path.join(dir, d.name, "manifest.json"))) return path.join(dir, d.name);
  return null;
}
// copy an unpacked extension into the library and load it
async function extInstallFrom(srcDir, o) {
  const root = manifestRoot(srcDir);
  if (!root) throw new Error("No manifest.json found there. Choose an unpacked extension folder, a .crx or a .zip.");
  const m = readManifest(root);
  if (!m || !m.manifest_version) throw new Error("That extension's manifest.json isn't valid.");
  const name = localize(root, m, m.name) || "extension";
  const dup = extSaved.find((x) => (o.storeId && x.storeId === o.storeId) || (o.replacePath && x.path === o.replacePath));
  if (dup && o.onlyIfNewer) { const old = readManifest(dup.path); if (old && verCmp(m.version, old.version) <= 0) return { unchanged: true, name }; }
  fs.mkdirSync(EXT_DIR(), { recursive: true });
  const dest = path.join(EXT_DIR(), extSlug(name) + "-" + crypto.randomBytes(3).toString("hex"));
  fs.cpSync(root, dest, { recursive: true, filter: (f) => path.basename(f) !== "_metadata" });
  let enabled = true;
  if (dup) {
    enabled = dup.enabled !== false;
    await extUnload(dup.path);
    if (inLib(dup.path)) { try { fs.rmSync(dup.path, { recursive: true, force: true }); } catch (e) {} }
    extSaved = extSaved.filter((x) => x !== dup); extErrors.delete(dup.path);
  }
  const entry = { path: dest, enabled, source: o.source, storeId: o.storeId || "", added: Date.now() };
  extSaved.push(entry); saveExt();
  if (enabled) { try { await extInit(); await extLoad(dest); } catch (e) { extErrors.set(dest, String((e && e.message) || e)); } }
  return { name, entry };
}
function crxToZip(buf) {
  if (buf.length > 4 && buf[0] === 0x50 && buf[1] === 0x4b) return buf; // already a zip
  if (buf.length < 16 || buf.toString("latin1", 0, 4) !== "Cr24") throw new Error("That isn't a valid .crx or .zip file.");
  const v = buf.readUInt32LE(4);
  if (v === 3) return buf.subarray(12 + buf.readUInt32LE(8));
  if (v === 2) return buf.subarray(16 + buf.readUInt32LE(8) + buf.readUInt32LE(12));
  throw new Error("Unsupported .crx version.");
}
async function extInstallBuffer(buf, o) {
  if (!extractZip) throw new Error("The unzip helper isn't installed. Run fix-and-run.bat again (it runs npm install).");
  const tmp = fs.mkdtempSync(path.join(require("os").tmpdir(), "nimbus-ext-"));
  try {
    const zip = path.join(tmp, "a.zip"), out = path.join(tmp, "x");
    fs.writeFileSync(zip, crxToZip(buf));
    await extractZip(zip, { dir: out });
    return await extInstallFrom(out, o);
  } finally { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (e) {} }
}
const storeIdOf = (t) => { const m = String(t || "").match(/[a-p]{32}/); return m ? m[0] : ""; };
async function storeDownload(id) {
  const url = "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=" + encodeURIComponent(process.versions.chrome) + "&acceptformat=crx2,crx3&x=" + encodeURIComponent("id=" + id + "&uc");
  let r;
  try { r = await diagTimed(() => net.fetch(url), 60000); } catch (e) { throw new Error("Couldn't reach the Chrome Web Store. Check your connection or proxy."); }
  if (!r.ok) throw new Error("The Chrome Web Store doesn't have that extension (error " + r.status + ").");
  const b = Buffer.from(await r.arrayBuffer());
  if (b.length < 1000) throw new Error("The Chrome Web Store sent nothing for that extension.");
  return b;
}
const bad = (e) => ({ error: String((e && e.message) || e) });
ipcMain.handle("ext-list", async (e) => { if (!fromHost(e)) return []; await extInit(); return extSaved.map(extMeta); });
ipcMain.handle("ext-add", async (e) => { // from an unpacked folder
  if (!fromHost(e)) return bad("Not allowed.");
  const r = await dialog.showOpenDialog(win, { title: "Choose the extension folder (the one that contains manifest.json)", properties: ["openDirectory"] });
  if (r.canceled || !r.filePaths[0]) return { cancelled: true };
  try { await extInit(); const x = await extInstallFrom(r.filePaths[0], { source: "folder" }); return { ok: true, name: x.name }; } catch (er) { return bad(er); }
});
ipcMain.handle("ext-add-file", async (e) => { // from a .crx or .zip
  if (!fromHost(e)) return bad("Not allowed.");
  const r = await dialog.showOpenDialog(win, { title: "Choose an extension file", properties: ["openFile"], filters: [{ name: "Extension (.crx, .zip)", extensions: ["crx", "zip"] }] });
  if (r.canceled || !r.filePaths[0]) return { cancelled: true };
  try { await extInit(); const x = await extInstallBuffer(fs.readFileSync(r.filePaths[0]), { source: "file" }); return { ok: true, name: x.name }; } catch (er) { return bad(er); }
});
ipcMain.handle("ext-add-store", async (e, input) => { // from the Chrome Web Store (link or 32-letter ID)
  if (!fromHost(e)) return bad("Not allowed.");
  const id = storeIdOf(input);
  if (!id) return bad("Paste a Chrome Web Store link, or the 32-letter extension ID.");
  try { await extInit(); const x = await extInstallBuffer(await storeDownload(id), { source: "store", storeId: id }); return { ok: true, name: x.name }; } catch (er) { return bad(er); }
});
ipcMain.handle("ext-update-all", async (e) => { // re-check every Web Store extension
  if (!fromHost(e)) return bad("Not allowed.");
  let updated = 0, failed = 0;
  await extInit();
  for (const x of extSaved.filter((y) => y.source === "store" && y.storeId)) {
    try { const r = await extInstallBuffer(await storeDownload(x.storeId), { source: "store", storeId: x.storeId, onlyIfNewer: true }); if (!r.unchanged) updated++; } catch (er) { failed++; }
  }
  return { ok: true, updated, failed };
});
ipcMain.handle("ext-import", async (e, p) => { // move an older "linked" folder into the library
  if (!fromHost(e)) return bad("Not allowed.");
  const x = extSaved.find((y) => y.path === p);
  if (!x || inLib(p)) return bad("Nothing to import.");
  try { const r = await extInstallFrom(p, { source: "folder", replacePath: p }); return { ok: true, name: r.name }; } catch (er) { return bad(er); }
});
ipcMain.handle("ext-toggle", async (e, p, on) => {
  if (!fromHost(e)) return bad("Not allowed.");
  const x = extSaved.find((y) => y.path === p);
  if (!x) return { error: "Extension not found." };
  if (on) { try { await extLoad(p); } catch (er) { extErrors.set(p, String((er && er.message) || er)); return { error: "Couldn’t turn it on: " + ((er && er.message) || er) }; } }
  else await extUnload(p);
  x.enabled = !!on;
  saveExt();
  return { ok: true };
});
ipcMain.handle("ext-remove", async (e, p) => {
  if (!fromHost(e)) return false;
  await extUnload(p);
  extSaved = extSaved.filter((x) => x.path !== p);
  extErrors.delete(p);
  saveExt();
  if (inLib(p)) { try { fs.rmSync(p, { recursive: true, force: true }); } catch (er) {} } // only ever deletes inside the library folder
  return true;
});
ipcMain.handle("ext-folder", (e) => { if (!fromHost(e)) return false; fs.mkdirSync(EXT_DIR(), { recursive: true }); return shell.openPath(EXT_DIR()); });


// ---------- saved passwords ----------
// Every record is encrypted with your Windows / macOS account key. If you set a master password, each record is ALSO
// encrypted with a key derived from it (scrypt + AES-256-GCM). That key lives only in memory while unlocked.
const fromHost = (e) => { try { if (e.sender.getType() !== "window") return false; if (e.senderFrame && e.sender.mainFrame && e.senderFrame !== e.sender.mainFrame) return false; return true; } catch (x) { return false; } };
const udata = (f) => path.join(app.getPath("userData"), f);
const pwFile = () => udata("passwords.json");
const vaultFile = () => udata("vault.json");
const stateFile = () => udata("vault-state.json");
const writeAtomic = (f, s) => { fs.mkdirSync(path.dirname(f), { recursive: true }); const t = f + ".tmp"; fs.writeFileSync(t, s); fs.renameSync(t, f); };
let recs = []; // {id, blob, updated, origin?, user?}  (origin/user only present while readable)
let DK = null, lockTimer = null;
const encAvail = () => safeStorage.isEncryptionAvailable();
const encJ = (o) => { if (!encAvail()) throw new Error("Encryption isn't available on this computer, so passwords can't be stored safely."); return safeStorage.encryptString(JSON.stringify(o)).toString("base64"); };
const decJ = (b) => { try { return JSON.parse(safeStorage.decryptString(Buffer.from(b, "base64"))); } catch (e) { return null; } };
const wrapDK = (key, s) => { const iv = crypto.randomBytes(12), c = crypto.createCipheriv("aes-256-gcm", key, iv); const ct = Buffer.concat([c.update(s, "utf8"), c.final()]); return "M1:" + Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64"); };
const unwrapDK = (key, b) => { try { const buf = Buffer.from(b.slice(3), "base64"), d = crypto.createDecipheriv("aes-256-gcm", key, buf.subarray(0, 12)); d.setAuthTag(buf.subarray(12, 28)); return Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString("utf8"); } catch (e) { return null; } };
const innerOf = (r, key) => (r.blob.startsWith("M1:") ? (key ? unwrapDK(key, r.blob) : null) : r.blob);
const openRec = (r) => { const s = innerOf(r, DK); return s ? decJ(s) : null; };
const sealObj = (o) => { const s = encJ(o); return DK ? wrapDK(DK, s) : s; };
const setMeta = (r, d) => { if (d && d.origin) { r.origin = d.origin; r.user = d.user || ""; } };
function savePasswords() { try { try { fs.copyFileSync(pwFile(), pwFile() + ".bak"); } catch (x) {} writeAtomic(pwFile(), JSON.stringify(recs.map((x) => ({ id: x.id, blob: x.blob, updated: x.updated })))); return true; } catch (e) { return false; } }
const cleanOrigin = (o) => { try { const u = new URL(o); return /^https?:$/.test(u.protocol) ? u.origin : ""; } catch (e) { return ""; } };
const newId = () => crypto.randomBytes(9).toString("hex");

let vault = null, fails = 0, lockedUntil = 0, rounds = 0;
try { const v = JSON.parse(fs.readFileSync(vaultFile(), "utf8")); if (v && v.salt && v.hash) vault = v; } catch (e) {}
try { const s = JSON.parse(fs.readFileSync(stateFile(), "utf8")); fails = +s.fails || 0; lockedUntil = +s.lockedUntil || 0; rounds = +s.rounds || 0; } catch (e) {}
const saveState = () => { try { writeAtomic(stateFile(), JSON.stringify({ fails, lockedUntil, rounds })); } catch (e) {} };
const KDF_N = 65536; // cost for new master passwords (older vaults keep their own value in vault.n)
const kdf = (p, salt, n) => crypto.scryptSync(String(p), Buffer.from(salt, "base64"), 32, { N: n || 16384, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
const hashPw = (p, salt, n) => kdf(p, salt, n).toString("base64");
const deriveKey = (p, ksalt, n) => kdf(p, ksalt + "", n);
const vaultOpen = () => !vault || DK !== null;
const touch = () => { clearTimeout(lockTimer); if (vault && DK) lockTimer = setTimeout(lockVault, 5 * 60000); };
function lockVault() { if (DK) DK.fill(0); DK = null; clearTimeout(lockTimer); for (const r of recs) if (r.blob.startsWith("M1:")) { delete r.origin; delete r.user; } }
function checkMaster(p) {
  if (!vault) return true;
  if (Date.now() < lockedUntil) return false;
  const ok = crypto.timingSafeEqual(Buffer.from(hashPw(p, vault.salt, vault.n)), Buffer.from(vault.hash));
  if (ok) { fails = 0; rounds = 0; saveState(); return true; }
  if (++fails >= 5) { lockedUntil = Date.now() + Math.min(3600000, 30000 * Math.pow(2, rounds++)); fails = 0; }
  saveState();
  return false;
}
function loadPasswords() {
  recs = [];
  let a = [];
  try { a = JSON.parse(fs.readFileSync(pwFile(), "utf8")); } catch (e) { return; }
  if (!Array.isArray(a)) return;
  let changed = false;
  for (const x of a) {
    if (!x || !x.id) continue;
    if (typeof x.blob === "string") { const r = { id: x.id, blob: x.blob, updated: x.updated || 0 }; if (!x.blob.startsWith("M1:")) setMeta(r, decJ(x.blob)); recs.push(r); }
    else if (x.origin && typeof x.enc === "string") { // oldest format
      try { const p = safeStorage.decryptString(Buffer.from(x.enc, "base64")); const o = { origin: x.origin, user: x.user || "", pass: p }; const r = { id: x.id, blob: encJ(o), updated: x.updated || 0 }; setMeta(r, o); recs.push(r); changed = true; } catch (e) {}
    }
  }
  if (changed) savePasswords();
}
function unlockRecs() {
  let changed = false;
  for (const r of recs) {
    if (r.blob.startsWith("M1:")) setMeta(r, openRec(r));
    else { r.blob = wrapDK(DK, r.blob); changed = true; } // a record saved before the master password existed
  }
  if (changed) savePasswords();
}
ipcMain.handle("vault-status", (e) => fromHost(e) ? { set: !!vault, open: vaultOpen(), wait: Math.max(0, Math.ceil((lockedUntil - Date.now()) / 1000)) } : { set: true, open: false, wait: 0 });
ipcMain.handle("vault-unlock", (e, p) => {
  if (!fromHost(e) || !vault) return { ok: !!vault ? false : true };
  if (Date.now() < lockedUntil) return { ok: false, error: "Too many tries. Wait and try again later." };
  if (!checkMaster(p)) return { ok: false, error: Date.now() < lockedUntil ? "Too many tries. Wait and try again later." : "Wrong master password." };
  if (!vault.ksalt) { vault.ksalt = crypto.randomBytes(16).toString("base64"); try { writeAtomic(vaultFile(), JSON.stringify(vault)); } catch (x) { return { ok: false, error: "Couldn't save." }; } }
  DK = deriveKey(p, vault.ksalt, vault.n); unlockRecs(); touch(); scheduleSync();
  return { ok: true };
});
ipcMain.handle("vault-lock", (e) => { if (fromHost(e)) lockVault(); return true; });
ipcMain.handle("vault-set", (e, nw, old) => {
  if (!fromHost(e)) return { ok: false };
  let oldKey = null;
  if (vault) {
    if (!checkMaster(old)) return { ok: false, error: Date.now() < lockedUntil ? "Too many tries. Wait and try again later." : "The current master password is wrong." };
    oldKey = vault.ksalt ? deriveKey(old, vault.ksalt, vault.n) : null;
  }
  const inner = recs.map((r) => (r.blob.startsWith("M1:") ? (oldKey ? unwrapDK(oldKey, r.blob) : null) : r.blob));
  if (inner.some((s) => s == null)) return { ok: false, error: "Some saved passwords couldn't be read, so nothing was changed." };
  const snap = recs.map((r) => ({ ...r })), oldVault = vault, oldDK = DK;
  const rollback = () => { recs = snap; vault = oldVault; DK = oldDK; };
  try { if (fs.existsSync(vaultFile())) fs.copyFileSync(vaultFile(), vaultFile() + ".bak"); } catch (x) {}
  if (!nw) { // remove the master password: write the plain records FIRST, then delete the vault
    recs.forEach((r, i) => { r.blob = inner[i]; setMeta(r, decJ(inner[i])); });
    if (!savePasswords()) { rollback(); return { ok: false, error: "Couldn't write the password file, so nothing was changed." }; }
    DK = null; vault = null; clearTimeout(lockTimer);
    try { fs.unlinkSync(vaultFile()); } catch (x) {}
    return { ok: true };
  }
  if (String(nw).length < 6) return { ok: false, error: "Use at least 6 characters." };
  const salt = crypto.randomBytes(16).toString("base64"), ksalt = crypto.randomBytes(16).toString("base64");
  const nv = { salt, hash: hashPw(nw, salt, KDF_N), ksalt, n: KDF_N }, key = deriveKey(nw, ksalt, KDF_N);
  try { writeAtomic(vaultFile(), JSON.stringify(nv)); } catch (x) { return { ok: false, error: "Couldn't save." }; }
  vault = nv; DK = key;
  recs.forEach((r, i) => { r.blob = wrapDK(key, inner[i]); setMeta(r, decJ(inner[i])); });
  if (!savePasswords()) { // put the old vault back so nothing is lost
    rollback();
    try { if (oldVault) writeAtomic(vaultFile(), JSON.stringify(oldVault)); else fs.unlinkSync(vaultFile()); } catch (x) {}
    return { ok: false, error: "Couldn't write the password file, so nothing was changed." };
  }
  touch();
  return { ok: true };
});

ipcMain.handle("pw-list", (e) => { if (!fromHost(e) || !vaultOpen()) return []; touch(); return recs.filter((x) => x.origin).map((x) => ({ id: x.id, origin: x.origin, user: x.user, updated: x.updated })); });
ipcMain.handle("pw-for", (e, origin) => (fromHost(e) && vaultOpen() && (touch() || true)) ? recs.filter((x) => x.origin === origin).map((x) => ({ id: x.id, user: x.user })) : []);
ipcMain.handle("pw-get", (e, id) => {
  if (!fromHost(e)) return null;
  if (!vaultOpen()) return { locked: true };
  touch();
  const x = recs.find((y) => y.id === id);
  const d = x && openRec(x);
  return d ? { user: d.user, pass: d.pass, origin: d.origin } : null;
});
ipcMain.handle("pw-save", (e, o) => {
  if (!fromHost(e) || !o) return { ok: false, error: "Not allowed." };
  if (!vaultOpen()) return { ok: false, error: "Unlock with your master password first." };
  const origin = cleanOrigin(o.origin), user = String(o.user || "").slice(0, 200), pass = String(o.pass || "");
  if (!origin) return { ok: false, error: "Enter a full website address like https://example.com" };
  if (!pass) return { ok: false, error: "Enter a password." };
  let blob; try { blob = sealObj({ origin, user, pass }); } catch (er) { return { ok: false, error: er.message }; }
  const x = (o.id && recs.find((y) => y.id === o.id)) || recs.find((y) => y.origin === origin && y.user === user);
  if (x) { x.origin = origin; x.user = user; x.blob = blob; x.updated = Date.now(); }
  else recs.push({ id: newId(), origin, user, blob, updated: Date.now() });
  if (!savePasswords()) return { ok: false, error: "Couldn't write the password file." };
  touch(); scheduleSync();
  return { ok: true };
});
ipcMain.handle("pw-delete", (e, id) => { if (!fromHost(e) || !vaultOpen()) return false; recs = recs.filter((x) => x.id !== id); tombs[id] = Date.now(); saveTombs(); savePasswords(); scheduleSync(); return true; });
let clipTimer = null;
ipcMain.handle("clip-copy", (e, text, ms) => {
  if (!fromHost(e)) return false;
  const { clipboard } = require("electron");
  text = String(text); clipboard.writeText(text);
  clearTimeout(clipTimer);
  clipTimer = setTimeout(() => { try { if (clipboard.readText() === text) clipboard.clear(); } catch (x) {} }, Math.min(Math.max(+ms || 30000, 5000), 120000));
  return true;
});
const SN = 131072; // scrypt cost for backups / exports
function wrapSecret(pass, obj) {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12), key = crypto.scryptSync(String(pass), salt, 32, { N: SN, r: 8, p: 1, maxmem: 512 * 1024 * 1024 });
  const c = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  const ct = Buffer.concat([c.update(JSON.stringify(obj), "utf8"), c.final()]);
  return { alg: "scrypt+aes-256-gcm", n: SN, salt: salt.toString("base64"), iv: iv.toString("base64"), tag: c.getAuthTag().toString("base64"), ct: ct.toString("base64") };
}
function unwrapSecret(pass, b) {
  const salt = Buffer.from(String(b.salt), "base64"), iv = Buffer.from(String(b.iv), "base64"), tag = Buffer.from(String(b.tag), "base64");
  const n = b.n === undefined ? 16384 : +b.n;
  if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16 || ![16384, 65536, 131072, 262144].includes(n)) throw new Error("bad blob");
  const key = crypto.scryptSync(String(pass), salt, 32, { N: n, r: 8, p: 1, maxmem: 1024 * 1024 * 1024 });
  const d = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  d.setAuthTag(tag);
  return JSON.parse(Buffer.concat([d.update(Buffer.from(b.ct, "base64")), d.final()]).toString("utf8"));
}
ipcMain.handle("pw-export", (e, pass) => {
  if (!fromHost(e)) return { error: "Not allowed." };
  if (!vaultOpen()) return { error: "Unlock with your master password first." };
  if (String(pass || "").length < 8) return { error: "Use a passphrase of at least 8 characters." };
  const all = recs.map((x) => openRec(x)).filter((x) => x && x.pass != null).map((x) => ({ origin: x.origin, user: x.user, pass: x.pass }));
  return { ok: true, blob: wrapSecret(pass, all), count: all.length };
});
ipcMain.handle("pw-import", (e, blob, pass) => {
  if (!fromHost(e)) return { error: "Not allowed." };
  if (!vaultOpen()) return { error: "Unlock with your master password first." };
  let list;
  try { list = unwrapSecret(pass, blob); } catch (er) { return { error: "Wrong passphrase, or the backup is damaged." }; }
  if (!Array.isArray(list)) return { error: "That backup has no passwords." };
  let n = 0;
  for (const x of list) {
    const origin = cleanOrigin(x && x.origin), user = String((x && x.user) || "").slice(0, 200);
    if (!origin || !x.pass || recs.some((y) => y.origin === origin && y.user === user)) continue;
    try { recs.push({ id: newId(), origin, user, blob: sealObj({ origin, user, pass: String(x.pass) }), updated: Date.now() }); n++; } catch (er) {}
  }
  savePasswords();
  return { ok: true, count: n };
});
ipcMain.handle("blob-wrap", (e, pass, obj) => { if (!fromHost(e) || String(pass || "").length < 8) return null; return wrapSecret(pass, obj); });
ipcMain.handle("blob-unwrap", (e, pass, blob) => { if (!fromHost(e)) return { error: "Not allowed." }; try { return { ok: true, obj: unwrapSecret(pass, blob) }; } catch (er) { return { error: "Wrong passphrase, or the file is damaged." }; } });

try { for (const ev of ["suspend", "lock-screen"]) powerMonitor.on(ev, () => { lockVault(); for (const w of BrowserWindow.getAllWindows()) { try { w.webContents.send("lock-app"); } catch (x) {} } }); } catch (e) {}
ipcMain.handle("idle-secs", (e) => { try { return fromHost(e) ? powerMonitor.getSystemIdleTime() : 0; } catch (x) { return 0; } });
// Self-check you can run on your own PC (Settings > Passwords): proves the encryption really works here.
ipcMain.handle("pw-selfcheck", (e) => {
  if (!fromHost(e)) return [];
  const out = [];
  const add = (name, ok, note) => out.push({ name, ok: !!ok, note: note || "" });
  add("Windows encryption is available", encAvail(), encAvail() ? "" : "Passwords cannot be saved on this computer.");
  try {
    const t = { origin: "https://selfcheck.invalid", user: "u", pass: "p-" + crypto.randomBytes(6).toString("hex") };
    const b = encJ(t), raw = Buffer.from(b, "base64").toString("latin1");
    add("Encrypted data doesn't contain the password", !raw.includes(t.pass));
    add("Decrypts back correctly", (decJ(b) || {}).pass === t.pass);
    const k = crypto.randomBytes(32), w = wrapDK(k, b);
    add("Master-password layer round-trips", unwrapDK(k, w) === b);
    add("Wrong key is rejected", unwrapDK(crypto.randomBytes(32), w) === null);
    const tampered = w.slice(0, -4) + (w.slice(-4) === "AAAA" ? "BBBB" : "AAAA");
    add("Tampered data is rejected", unwrapDK(k, tampered) === null);
    const x = wrapSecret("selfcheck-pass", { a: 1 });
    let ok2 = false; try { ok2 = unwrapSecret("selfcheck-pass", x).a === 1; } catch (er) {}
    add("Backup encryption round-trips", ok2);
    let bad = true; try { unwrapSecret("wrong-pass-x", x); } catch (er) { bad = false; }
    add("Backup rejects the wrong passphrase", !bad);
  } catch (er) { add("Self-check ran without errors", false, er.message); }
  let plain = true;
  try { const f = fs.readFileSync(pwFile(), "utf8"); plain = recs.some((r) => r.origin && f.includes(r.origin.replace(/^https?:\/\//, ""))); } catch (er) { plain = false; }
  add("Your password file shows no readable site names", !plain);
  add("Master password is " + (vault ? "set" : "NOT set"), !!vault, vault ? "" : "Set one for the extra encryption layer.");
  return out;
});


// ---------- password checkup: weak, reused and breached (only the first 5 characters of a SHA-1 hash ever leave this PC) ----------
const COMMON = new Set(["password", "123456", "12345678", "qwerty", "letmein", "111111", "abc123", "iloveyou", "admin", "welcome", "monkey", "dragon", "passw0rd", "123123", "000000"]);
ipcMain.handle("pw-checkup", async (e) => {
  if (!fromHost(e)) return { error: "Not allowed." };
  if (!vaultOpen()) return { error: "Unlock with your master password first." };
  touch();
  const items = recs.filter((r) => r.origin).map((r) => { const d = openRec(r); return d ? { id: r.id, origin: r.origin, user: r.user, pass: String(d.pass) } : null; }).filter(Boolean);
  const counts = new Map(); items.forEach((i) => counts.set(i.pass, (counts.get(i.pass) || 0) + 1));
  const groups = new Map();
  items.forEach((i) => { i.h = crypto.createHash("sha1").update(i.pass).digest("hex").toUpperCase(); const p = i.h.slice(0, 5); if (!groups.has(p)) groups.set(p, []); groups.get(p).push(i); });
  let netFail = false;
  const prefixes = [...groups.keys()]; let k = 0;
  await Promise.all(Array.from({ length: 6 }, async () => {
    while (k < prefixes.length) {
      const p = prefixes[k++];
      try {
        const r = await net.fetch("https://api.pwnedpasswords.com/range/" + p, { headers: { "Add-Padding": "true" } });
        if (!r.ok) { netFail = true; continue; }
        const map = new Map((await r.text()).split(/\r?\n/).map((l) => l.split(":")).filter((a) => a.length === 2).map((a) => [a[0].trim(), parseInt(a[1], 10) || 0]));
        for (const i of groups.get(p)) { const c = map.get(i.h.slice(5)); if (c) i.breach = c; }
      } catch (er) { netFail = true; }
    }
  }));
  const classes = (s) => [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(s)).length;
  const issues = [];
  for (const i of items) {
    const weak = i.pass.length < 8 || COMMON.has(i.pass.toLowerCase()) || (i.pass.length < 12 && classes(i.pass) < 2) || (i.user && i.pass.toLowerCase() === i.user.toLowerCase());
    const reused = counts.get(i.pass) > 1 ? counts.get(i.pass) : 0;
    if (weak || reused || i.breach) issues.push({ id: i.id, origin: i.origin, user: i.user, weak, reused, breach: i.breach || 0 });
  }
  return { ok: true, total: items.length, issues, netFail };
});

// ---------- sync across devices ----------
// Two ways, both end-to-end encrypted with your sync passphrase (scrypt + AES-256-GCM):
//  1) a file in a folder you choose (OneDrive / Google Drive / Dropbox ...) - works across the internet
//  2) directly between computers on the same network (no cloud, no account)
// What syncs: saved passwords, plus bookmarks, shortcuts, groups and notes.
const tombFile = () => udata("tombs.json");
const syncCfgFile = () => udata("sync.json");
const extraFile = () => udata("sync-extra.json");
let tombs = {}, syncCfg = null, syncTimer = null, syncState = { last: 0, error: "", peers: 0 };
let extra = {}; // {key: {v: "<json string>", t: ms}}  bookmarks etc, last-writer-wins per key
try { tombs = JSON.parse(fs.readFileSync(tombFile(), "utf8")) || {}; } catch (e) {}
try { const c = JSON.parse(fs.readFileSync(syncCfgFile(), "utf8")); if (c && c.pe) syncCfg = { dir: c.dir || "", pe: c.pe, lan: !!c.lan }; } catch (e) {}
try { extra = JSON.parse(fs.readFileSync(extraFile(), "utf8")) || {}; } catch (e) {}
const SYNC_KEYS = ["cb_bookmarks", "cb_shortcuts", "cb_notes", "cb_groups"];
function saveTombs() { const cut = Date.now() - 180 * 86400000; for (const k of Object.keys(tombs)) if (tombs[k] < cut) delete tombs[k]; try { writeAtomic(tombFile(), JSON.stringify(tombs)); } catch (e) {} }
const saveExtra = () => { try { writeAtomic(extraFile(), JSON.stringify(extra)); } catch (e) {} };
const saveCfg = () => { try { if (syncCfg) writeAtomic(syncCfgFile(), JSON.stringify(syncCfg)); } catch (e) {} };
const syncPass = () => { try { return safeStorage.decryptString(Buffer.from(syncCfg.pe, "base64")); } catch (e) { return null; } };
const syncPath = () => path.join(syncCfg.dir, "nimbus-passwords.sync");
function scheduleSync() { if (!syncCfg) return; clearTimeout(syncTimer); syncTimer = setTimeout(() => { syncNow(); lanAnnounce(); }, 3000); }
function buildPayload() {
  const entries = vaultOpen() ? recs.filter((r) => r.origin).map((r) => { const d = openRec(r); return d && { id: r.id, origin: d.origin, user: d.user, pass: d.pass, updated: r.updated }; }).filter(Boolean) : [];
  return { v: 2, entries, tomb: tombs, extra };
}
function mergeRemote(remote) { // returns true if the password side was merged (needs the vault unlocked)
  if (!remote || typeof remote !== "object") return false;
  for (const [k, x] of Object.entries(remote.extra || {})) {
    if (!SYNC_KEYS.includes(k) || !x || typeof x.v !== "string" || typeof x.t !== "number") continue;
    try { JSON.parse(x.v); } catch (er) { continue; }
    if (!extra[k] || x.t > extra[k].t) extra[k] = { v: x.v, t: x.t };
  }
  saveExtra();
  if (!vaultOpen()) return false;
  for (const [id, ts] of Object.entries(remote.tomb || {})) if (typeof ts === "number" && !(tombs[id] >= ts)) tombs[id] = ts;
  recs = recs.filter((r) => !(tombs[r.id] >= r.updated));
  for (const x of Array.isArray(remote.entries) ? remote.entries : []) {
    const origin = cleanOrigin(x && x.origin);
    if (!x || typeof x.id !== "string" || !origin || typeof x.pass !== "string" || !x.pass || typeof x.updated !== "number") continue;
    if (tombs[x.id] >= x.updated) continue;
    const user = String(x.user || "").slice(0, 200), pw = x.pass.slice(0, 1000);
    const local = recs.find((r) => r.id === x.id);
    if (local) { if (x.updated > local.updated) { local.blob = sealObj({ origin, user, pass: pw }); local.origin = origin; local.user = user; local.updated = x.updated; } continue; }
    const dup = recs.find((r) => r.origin === origin && r.user === user);
    if (dup) {
      if (x.updated > dup.updated) { tombs[dup.id] = Date.now(); recs = recs.filter((r) => r !== dup); }
      else { tombs[x.id] = Date.now(); continue; }
    }
    recs.push({ id: x.id, blob: sealObj({ origin, user, pass: pw }), updated: x.updated, origin, user });
  }
  savePasswords(); saveTombs();
  return true;
}
function syncNow() { // the folder side
  if (!syncCfg) return { ok: false, error: "Sync is off." };
  if (!syncCfg.dir) { lanAnnounce(); return { ok: true, count: recs.filter((r) => r.origin).length, lan: true }; }
  const pass = syncPass();
  if (!pass) { syncState.error = "Couldn't read the sync passphrase. Set sync up again."; return { ok: false, error: syncState.error }; }
  try {
    let remote = null;
    if (fs.existsSync(syncPath())) {
      try { remote = unwrapSecret(pass, JSON.parse(fs.readFileSync(syncPath(), "utf8"))); }
      catch (er) { syncState.error = "Wrong sync passphrase, or the sync file is damaged."; return { ok: false, error: syncState.error }; }
    }
    if (remote) mergeRemote(remote);
    writeAtomic(syncPath(), JSON.stringify(wrapSecret(pass, buildPayload())));
    syncState.last = Date.now(); syncState.error = vaultOpen() ? "" : "Locked: only bookmarks and notes synced. Unlock to sync passwords.";
    lanAnnounce();
    return { ok: true, count: recs.filter((r) => r.origin).length };
  } catch (er) {
    syncState.error = "Couldn't sync: " + (er && er.message || er);
    return { ok: false, error: syncState.error };
  }
}
// --- same-network sync ---
const dgram = require("dgram"), netmod = require("net"), osmod = require("os");
const LAN_PORT = +process.env.NIMBUS_LAN_PORT || 47601, DISC_PORT = 47600, MY_ID = crypto.randomBytes(8).toString("hex");
let lanSrv = null, lanUdp = null, lanTimer = null; const lastPeer = {};
const isPrivateIp = (a) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(String(a).replace(/^::ffff:/, ""));
function lanExchange(sock, initiator) {
  let buf = Buffer.alloc(0), need = -1, done = false;
  const fin = () => { done = true; try { sock.destroy(); } catch (e) {} };
  sock.setTimeout(20000, fin); sock.on("error", fin);
  const pass = syncPass();
  if (!pass || !syncCfg || !syncCfg.lan) return fin();
  try {
    const out = Buffer.from(JSON.stringify(wrapSecret(pass, buildPayload())));
    const hdr = Buffer.alloc(4); hdr.writeUInt32BE(out.length); sock.write(Buffer.concat([hdr, out]));
  } catch (e) { return fin(); }
  sock.on("data", (d) => {
    if (done) return;
    buf = Buffer.concat([buf, d]);
    if (buf.length > 8 * 1024 * 1024) return fin();
    if (need < 0 && buf.length >= 4) need = buf.readUInt32BE(0);
    if (need >= 0 && need <= 8 * 1024 * 1024 && buf.length >= 4 + need) {
      try { mergeRemote(unwrapSecret(pass, JSON.parse(buf.subarray(4, 4 + need).toString("utf8")))); syncState.last = Date.now(); syncState.error = ""; syncState.peers++; } catch (e) {}
      fin();
    } else if (need > 8 * 1024 * 1024) fin();
  });
}
function lanAnnounce() {
  if (!lanUdp || !syncCfg || !syncCfg.lan) return;
  try { const m = Buffer.from(JSON.stringify({ t: "nimbus-sync", id: MY_ID, port: LAN_PORT })); lanUdp.send(m, 0, m.length, DISC_PORT, "255.255.255.255"); } catch (e) {}
}
function lanStart() {
  if (lanSrv || !syncCfg || !syncCfg.lan) return;
  try {
    lanSrv = netmod.createServer((s) => { if (isPrivateIp(s.remoteAddress) || (process.env.NIMBUS_LAN_PEER || process.env.NIMBUS_LAN_PORT) && /127\.0\.0\.1|::1/.test(s.remoteAddress)) lanExchange(s, false); else s.destroy(); });
    lanSrv.on("error", () => { try { lanSrv.close(); } catch (e) {} lanSrv = null; });
    lanSrv.listen(LAN_PORT, "0.0.0.0");
    lanUdp = dgram.createSocket({ type: "udp4", reuseAddr: true });
    lanUdp.on("error", () => {});
    lanUdp.on("message", (msg, rinfo) => {
      try {
        const m = JSON.parse(msg.toString());
        if (m.t !== "nimbus-sync" || m.id === MY_ID || !isPrivateIp(rinfo.address) || !Number.isInteger(m.port)) return;
        if (Date.now() - (lastPeer[m.id] || 0) < 15000) return;
        lastPeer[m.id] = Date.now();
        const s = netmod.connect({ host: rinfo.address.replace(/^::ffff:/, ""), port: m.port }, () => lanExchange(s, true));
        s.on("error", () => {});
      } catch (e) {}
    });
    lanUdp.bind(DISC_PORT, () => { try { lanUdp.setBroadcast(true); } catch (e) {} });
    lanTimer = setInterval(lanAnnounce, 45000);
    setTimeout(lanAnnounce, 1500);
    if (process.env.NIMBUS_LAN_PEER) setTimeout(() => { const [h, p] = process.env.NIMBUS_LAN_PEER.split(":"); const s = netmod.connect({ host: h, port: +p }, () => lanExchange(s, true)); s.on("error", () => {}); }, 2500); // test hook
  } catch (e) { lanStop(); }
}
function lanStop() { clearInterval(lanTimer); try { lanSrv && lanSrv.close(); } catch (e) {} try { lanUdp && lanUdp.close(); } catch (e) {} lanSrv = null; lanUdp = null; }
app.on("ready", () => { setTimeout(lanStart, 2000); });
ipcMain.handle("sync-status", (e) => fromHost(e) ? { on: !!syncCfg, dir: syncCfg ? syncCfg.dir : "", lan: !!(syncCfg && syncCfg.lan), last: syncState.last, error: syncState.error, peers: syncState.peers } : { on: false });
ipcMain.handle("sync-choose", async (e) => { if (!fromHost(e)) return null; const r = await dialog.showOpenDialog(win, { title: "Choose a folder to sync through (e.g. OneDrive)", properties: ["openDirectory", "createDirectory"] }); return r.canceled || !r.filePaths[0] ? null : r.filePaths[0]; });
ipcMain.handle("sync-setup", (e, dir, pass, lan) => {
  if (!fromHost(e)) return { ok: false, error: "Not allowed." };
  if (!vaultOpen()) return { ok: false, error: "Unlock with your master password first." };
  if (dir && !fs.existsSync(dir)) return { ok: false, error: "That folder doesn't exist." };
  if (!dir && !lan) return { ok: false, error: "Choose a folder or network sync." };
  if (String(pass || "").length < 8) return { ok: false, error: "Use a sync passphrase of at least 8 characters." };
  let pe; try { pe = safeStorage.encryptString(String(pass)).toString("base64"); } catch (er) { return { ok: false, error: "Encryption isn't available on this computer." }; }
  const old = syncCfg; syncCfg = { dir: dir || "", pe, lan: !!lan };
  const r = syncNow();
  if (!r.ok) { syncCfg = old; return r; }
  saveCfg(); if (syncCfg.lan) lanStart();
  return r;
});
ipcMain.handle("sync-lan", (e, on) => { if (!fromHost(e) || !syncCfg) return false; syncCfg.lan = !!on; saveCfg(); if (on) lanStart(); else lanStop(); return true; });
ipcMain.handle("sync-now", (e) => { if (!fromHost(e)) return { ok: false }; const r = syncNow(); lanAnnounce(); return r; });
ipcMain.handle("sync-off", (e) => { if (!fromHost(e)) return false; syncCfg = null; lanStop(); try { fs.unlinkSync(syncCfgFile()); } catch (x) {} syncState = { last: 0, error: "", peers: 0 }; return true; });
// bookmarks / shortcuts / notes: the window pushes what it has and gets back anything newer from another computer
ipcMain.handle("sync-data", (e, local, seen) => {
  if (!fromHost(e) || !syncCfg || !local || typeof local !== "object") return { apply: {} };
  const apply = {};
  for (const k of SYNC_KEYS) {
    const v = local[k];
    if (typeof v !== "string") { if (extra[k]) apply[k] = extra[k].v; continue; }
    const cur = extra[k];
    if (!cur) extra[k] = { v, t: Date.now() };
    else if (cur.v === v) continue;
    else if (seen && seen[k] === true && seen.__v && seen.__v[k] !== v) extra[k] = { v, t: Date.now() }; // edited here since last sync
    else apply[k] = cur.v; // another computer has newer data
  }
  saveExtra(); scheduleSync();
  return { apply };
});

// ---------- Windows Hello (fingerprint / face / PIN) before showing or copying a password ----------
ipcMain.handle("hello-verify", (e) => new Promise((res) => {
  if (!fromHost(e)) return res({ ok: false, error: "Not allowed." });
  if (process.platform !== "win32") return res({ ok: false, error: "Windows Hello is only available on Windows." });
  const script = [
    "$ErrorActionPreference='Stop'",
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime",
    "[void][Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]",
    "$m=([System.WindowsRuntimeSystemExtensions].GetMethods()|Where-Object{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0]",
    "function Await($op,$t){$task=$m.MakeGenericMethod($t).Invoke($null,@($op));[void]$task.Wait(-1);$task.Result}",
    "$a=Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])",
    "if($a -ne 'Available'){Write-Output \"UNAVAILABLE:$a\";exit 0}",
    "$r=Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('Nimbus: confirm it is you')) ([Windows.Security.Credentials.UI.UserConsentVerifierResult])",
    "Write-Output \"RESULT:$r\"",
  ].join("\n");
  execFile("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], { timeout: 90000, windowsHide: true }, (err, out) => {
    const t = String(out || "");
    if (/RESULT:Verified/.test(t)) return res({ ok: true });
    if (/UNAVAILABLE/.test(t)) return res({ ok: false, error: "Windows Hello isn't set up on this PC (Settings › Accounts › Sign-in options)." });
    if (/RESULT:/.test(t)) return res({ ok: false, error: "Windows Hello didn't confirm it was you." });
    res({ ok: false, error: "Couldn't start Windows Hello." });
  });
}));

// ---------- page translation (the page text is sent to Google Translate) ----------
async function translateOne(t, tl) {
  try {
    const r = await net.fetch("https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=" + encodeURIComponent(tl) + "&dt=t&ie=UTF-8&oe=UTF-8", {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded;charset=UTF-8" }, body: "q=" + encodeURIComponent(t),
    });
    if (!r.ok) return t;
    const j = await r.json();
    return ((j[0] || []).map((x) => (x && x[0]) || "").join("")) || t;
  } catch (e) { return t; }
}
// Discover feeds: Google News headlines by topic (RSS), parsed here because the page itself can't fetch cross-site
const feedCache = new Map();
ipcMain.handle("feed-get", async (e, topic) => {
  const TOPICS = ["WORLD", "NATION", "BUSINESS", "TECHNOLOGY", "ENTERTAINMENT", "SPORTS", "SCIENCE", "HEALTH"];
  if (!TOPICS.includes(topic)) return [];
  const hit = feedCache.get(topic);
  if (hit && Date.now() - hit.t < 10 * 60 * 1000) return hit.items;
  const dec = (x) => x.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").trim();
  try {
    const r = await net.fetch(`https://news.google.com/rss/headlines/section/topic/${topic}?hl=en-AU&gl=AU&ceid=AU:en`, { headers: { "User-Agent": CHROME_UA } });
    if (!r.ok) return hit ? hit.items : [];
    const xml = await r.text();
    const items = [];
    for (const m of xml.matchAll(/<item>([\s\S]*?)<\/item>/g)) {
      const g = (t) => { const x = new RegExp("<" + t + "[^>]*>([\\s\\S]*?)</" + t + ">").exec(m[1]); return x ? dec(x[1]) : ""; };
      const src = g("source");
      let title = g("title");
      if (src && title.endsWith(" - " + src)) title = title.slice(0, -(src.length + 3));
      const link = g("link");
      if (title && /^https?:/.test(link)) items.push({ title, link, source: src, time: Date.parse(g("pubDate")) || 0 });
      if (items.length >= 8) break;
    }
    if (items.length) feedCache.set(topic, { t: Date.now(), items });
    return items;
  } catch (err) { return hit ? hit.items : []; }
});
ipcMain.handle("translate", async (e, texts, target) => {
  if (!fromHost(e) || !Array.isArray(texts)) return [];
  const tl = /^[a-zA-Z-]{2,8}$/.test(target) ? target : "en";
  const out = new Array(texts.length);
  let i = 0;
  await Promise.all(Array.from({ length: 8 }, async () => {
    while (i < texts.length) { const k = i++; out[k] = await translateOne(String(texts[k]).slice(0, 3000), tl); }
  }));
  return out;
});

// ---------- profiles ----------
const profFile = () => path.join(BASE_USERDATA, "profiles.json");
function profList() {
  try { const a = JSON.parse(fs.readFileSync(profFile(), "utf8")); return Array.isArray(a) ? a.filter((x) => typeof x === "string") : []; } catch (e) { return []; }
}
const profDir = (name) => path.join(BASE_USERDATA + " Profiles", name);
ipcMain.handle("profiles-list", () => ({ current: PROFILE || "Default", list: ["Default", ...profList()] }));
ipcMain.handle("profile-create", (_e, name) => {
  name = String(name || "").replace(/[^\w \-]/g, "").trim().slice(0, 24);
  if (!name || name.toLowerCase() === "default") return { error: "Enter a profile name (letters, numbers and spaces)." };
  const l = profList();
  if (l.some((x) => x.toLowerCase() === name.toLowerCase())) return { error: "That profile already exists." };
  l.push(name);
  try { fs.mkdirSync(BASE_USERDATA, { recursive: true }); fs.writeFileSync(profFile(), JSON.stringify(l)); } catch (e) { return { error: "Couldn't save the profile." }; }
  return { ok: true, name };
});
ipcMain.handle("profile-open", (_e, name) => {
  if (!["Default", ...profList()].includes(name)) return false;
  const args = app.isPackaged ? [] : [app.getAppPath()];
  args.push("--profile=" + (name === "Default" ? "default" : name));
  try { spawn(process.execPath, args, { detached: true, stdio: "ignore" }).unref(); return true; } catch (e) { return false; }
});
ipcMain.handle("profile-delete", (_e, name) => {
  if (!profList().includes(name) || name === PROFILE) return false;
  try { fs.writeFileSync(profFile(), JSON.stringify(profList().filter((x) => x !== name))); fs.rmSync(profDir(name), { recursive: true, force: true }); } catch (e) { return false; }
  return true;
});

// proxy username/password prompts
app.on("login", (event, _wc, _req, authInfo, callback) => {
  if (authInfo.isProxy && proxy.user) {
    event.preventDefault();
    callback(proxy.user, proxy.pass || "");
  }
});

const { nativeImage } = require("electron");
const ICON_FILE = path.join(__dirname, process.platform === "win32" ? "icon.ico" : "icon.png");
const APP_ICON = nativeImage.createFromPath(ICON_FILE);
if (APP_ICON.isEmpty()) console.log("[icon] could not load", ICON_FILE, "- exists:", fs.existsSync(ICON_FILE));
// own taskbar identity + icon, one per profile so each profile gets its own taskbar button that can be pinned
const AUMID = "com.nimbus.browser" + (PROFILE ? "." + PROFILE.replace(/[^A-Za-z0-9]/g, "") : "");
if (process.platform === "win32") app.setAppUserModelId(AUMID);
const APP_START = Date.now();
let win; // the window that was focused last
const wins = new Set();
ipcMain.on("set-overlay", (e, color, symbol, h) => {
  try {
    if (!fromHost(e)) return;
    const w = BrowserWindow.fromWebContents(e.sender);
    if (!w || w.isDestroyed() || typeof w.setTitleBarOverlay !== "function") return;
    const ok = (c) => typeof c === "string" && /^#[0-9a-f]{6}$/i.test(c);
    if (!ok(color) || !ok(symbol)) return;
    let z = 1; try { z = e.sender.getZoomFactor() || 1; } catch (x) {}
    const height = Math.max(24, Math.min(80, Math.round((Number(h) || 32) * z)));
    w.setTitleBarOverlay({ color, symbolColor: symbol, height });
  } catch (x) {}
});
function createWindow(o = {}) {
  const opt = {
    width: 1280,
    height: 860,
    autoHideMenuBar: true,
    show: !o.first,
    icon: APP_ICON,
    titleBarStyle: "hidden", // Nimbus draws its own header bar; Windows adds the minimise / maximise / close buttons on top of it
    titleBarOverlay: { color: "#f3f3f3", symbolColor: "#1f1f1f", height: 32 },
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      webviewTag: true, // lets index.html use <webview> to show real sites
    },
  };
  if (o.from && !o.from.isDestroyed()) {
    const b = o.from.getBounds();
    opt.width = b.width; opt.height = b.height; opt.x = b.x + 36; opt.y = b.y + 36;
  }
  if (o.x != null && o.y != null) { opt.x = Math.round(o.x); opt.y = Math.round(o.y); }
  const w = new BrowserWindow(opt);
  wins.add(w);
  win = w;
  if (!APP_ICON.isEmpty()) w.setIcon(APP_ICON);
  if (o.first) revealFirst(w);
  w.removeMenu(); // no File / Edit / View / Help bar
  w.on("page-title-updated", (ev) => ev.preventDefault());
  w.setTitle("Nimbus" + (PROFILE ? " — " + PROFILE : ""));
  if (process.platform === "win32") { // lets "Pin to taskbar" remember WHICH profile to open next time
    try {
      const rel = '"' + process.execPath + '" ' + (app.isPackaged ? "" : '"' + app.getAppPath() + '" ') + (PROFILE ? '--profile="' + PROFILE + '"' : "");
      const det = { appId: AUMID, relaunchCommand: rel.trim(), relaunchDisplayName: "Nimbus" + (PROFILE ? " - " + PROFILE : "") };
      if (!/\.asar/i.test(ICON_FILE) && fs.existsSync(ICON_FILE)) det.appIconPath = ICON_FILE;
      w.setAppDetails(det);
    } catch (e) {}
  }
  const query = {};
  if (o.second) { query.w = "1"; if (o.url) query.u = o.url; }
  w.loadFile("app.html", { query });
  w.on("focus", () => { win = w; });
  w.on("closed", () => {
    wins.delete(w);
    if (win === w) win = [...wins][0];
  });
  // the UI window must never navigate to a web page (it has the app's private bridge) and webviews can't get extra powers
  w.webContents.on("will-navigate", (ev, url) => { if (!/^file:/i.test(url)) ev.preventDefault(); });
  w.webContents.on("will-attach-webview", (ev, wp) => {
    delete wp.preload; delete wp.preloadURL;
    wp.nodeIntegration = false; wp.nodeIntegrationInSubFrames = false; wp.contextIsolation = true;
    wp.webSecurity = true; wp.allowRunningInsecureContent = false;
  });
  // window.open() from the UI itself (e.g. "Open in real tab") -> system browser
  w.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });
}
// the UI window that hosts a webview (or the contents themselves)
const hostOf = (c) => {
  const h = (c && c.hostWebContents) || c;
  if (h && !h.isDestroyed()) return h;
  return win && !win.isDestroyed() ? win.webContents : null;
};
ipcMain.handle("new-window", (e, url, pos) => {
  const from = BrowserWindow.fromWebContents(e.sender);
  createWindow({ second: true, url: /^https?:\/\//i.test(url || "") ? url : "", from, x: pos && pos.x, y: pos && pos.y });
  return true;
});
ipcMain.handle("tile-windows", (e) => {
  const list = [...wins].filter((w) => !w.isDestroyed());
  if (list.length < 2) return list.length;
  const from = BrowserWindow.fromWebContents(e.sender) || list[0];
  const a = screen.getDisplayMatching(from.getBounds()).workArea;
  list.sort((x, y) => x.getBounds().x - y.getBounds().x);
  const n = list.length, cols = n <= 3 ? n : Math.ceil(n / 2), rows = n <= 3 ? 1 : 2;
  list.forEach((w, i) => {
    if (w.isMaximized()) w.unmaximize();
    if (w.isFullScreen()) w.setFullScreen(false);
    const c = i % cols, r = Math.floor(i / cols);
    w.setBounds({ x: a.x + Math.round((a.width * c) / cols), y: a.y + Math.round((a.height * r) / rows), width: Math.round(a.width / cols), height: Math.round(a.height / rows) });
  });
  return n;
});

// target=_blank links / window.open inside a site -> open as a new tab in our UI
function buildContextMenu(contents, p, isWebview) {
  const send = (u, priv) => { const h = hostOf(contents); if (h) h.send("open-url", u, !!priv); };
  const sendSplit = (u) => { const h = hostOf(contents); if (h) h.send("open-split", u); };
  const t = [];
  const sep = () => { if (t.length && t[t.length - 1].type !== "separator") t.push({ type: "separator" }); };
  const isMail = (u) => /^mailto:/i.test(u);
  const short = (x, n) => (x.length > n ? x.slice(0, n) + "…" : x);

  // spelling help in text boxes
  if (p.isEditable && p.misspelledWord) {
    (p.dictionarySuggestions || []).slice(0, 5).forEach((w) => t.push({ label: w, click: () => contents.replaceMisspelling(w) }));
    t.push({ label: "Add to dictionary", click: () => contents.session.addWordToSpellCheckerDictionary(p.misspelledWord) });
    sep();
  }
  if (isWebview && p.linkURL) {
    if (isMail(p.linkURL)) {
      t.push({ label: "Copy email address", click: () => clipboard.writeText(p.linkURL.replace(/^mailto:/i, "").split("?")[0]) });
    } else {
      t.push(
        { label: "Open link in new tab", click: () => send(p.linkURL) },
        { label: "Open link in split view", click: () => sendSplit(p.linkURL) },
        { label: "Open link in new InPrivate tab", click: () => send(p.linkURL, true) },
        { label: "Open link in default browser", click: () => shell.openExternal(p.linkURL) },
        { label: "Download linked file", click: () => contents.downloadURL(p.linkURL) },
        { label: "Copy link address", click: () => clipboard.writeText(p.linkURL) }
      );
    }
    sep();
  }
  if (isWebview && p.mediaType === "image" && p.srcURL) {
    t.push(
      { label: "Open image in new tab", click: () => send(p.srcURL) },
      { label: "Save image", click: () => contents.downloadURL(p.srcURL) },
      { label: "Copy image", click: () => contents.copyImageAt(p.x, p.y) },
      { label: "Copy image address", click: () => clipboard.writeText(p.srcURL) }
    );
    if (/^https?:/i.test(p.srcURL)) t.push({ label: "Search Google for this image", click: () => send("https://lens.google.com/uploadbyurl?url=" + encodeURIComponent(p.srcURL)) });
    sep();
  }
  if (isWebview && (p.mediaType === "video" || p.mediaType === "audio") && p.srcURL) {
    const k = p.mediaType;
    t.push(
      { label: "Open " + k + " in new tab", click: () => send(p.srcURL) },
      { label: "Save " + k, click: () => contents.downloadURL(p.srcURL) },
      { label: "Copy " + k + " address", click: () => clipboard.writeText(p.srcURL) }
    );
    sep();
  }
  if (p.isEditable) {
    const f = p.editFlags || {};
    t.push(
      { role: "undo", enabled: f.canUndo !== false }, { role: "redo", enabled: f.canRedo !== false }, { type: "separator" },
      { role: "cut", enabled: !!f.canCut }, { role: "copy", enabled: !!f.canCopy }, { role: "paste", enabled: f.canPaste !== false },
      { role: "pasteAndMatchStyle", label: "Paste as plain text" }, { role: "selectAll" }
    );
  } else if (isWebview && p.selectionText && p.selectionText.trim()) {
    const q = p.selectionText.trim().slice(0, 300);
    t.push({ role: "copy" });
    t.push({ label: "Read aloud", click: () => { const h = hostOf(contents); if (h) h.send("speak", p.selectionText); } });
    if (/^(https?:\/\/\S+|[\w-]+(\.[\w-]+)+(\/\S*)?)$/i.test(q)) t.push({ label: "Go to “" + short(q, 30) + "”", click: () => send(/^https?:/i.test(q) ? q : "https://" + q) });
    t.push({ label: "Search Google for “" + short(q, 30) + "”", click: () => send("https://www.google.com/search?igu=1&q=" + encodeURIComponent(q)) });
  }
  if (isWebview && !p.isEditable) {
    sep();
    t.push({ label: "Hide this element", click: () => { const h = hostOf(contents); if (h) h.send("hide-at", { x: p.x, y: p.y }); } });
    sep();
    t.push(
      { label: "Back", enabled: contents.canGoBack(), click: () => contents.goBack() },
      { label: "Forward", enabled: contents.canGoForward(), click: () => contents.goForward() },
      { label: "Reload", click: () => contents.reload() },
      { type: "separator" },
      { label: "Select all", role: "selectAll" },
      { label: "Copy page address", click: () => clipboard.writeText(contents.getURL()) },
      { label: "Save page as…", click: async () => {
          const title = (contents.getTitle() || "page").replace(/[\\/:*?"<>|]+/g, "_").slice(0, 80);
          const r = await dialog.showSaveDialog(win, { defaultPath: path.join(app.getPath("downloads"), title + ".html"), filters: [{ name: "Web page", extensions: ["html"] }] });
          if (!r.canceled && r.filePath) contents.savePage(r.filePath, "HTMLComplete").catch(() => {});
        } },
      { label: "Print…", click: () => contents.print() },
      { type: "separator" },
      { label: "Inspect", click: () => contents.inspectElement(p.x, p.y) }
    );
  }
  while (t.length && t[t.length - 1].type === "separator") t.pop();
  return t;
}

app.on("web-contents-created", (_e, contents) => {
  const type = contents.getType();
  if (type === "webview" || type === "window") {
    const syncUA = (url) => {
      try {
        if (siteModes.get(contents.id) === "mobile") return;
        const want = type === "window" && isGoogleAuth(url) ? FIREFOX_UA : CHROME_UA;
        if (contents.getUserAgent() !== want) contents.setUserAgent(want);
      } catch (e) {}
    };
    contents.on("did-start-navigation", (_ev, url, _inPlace, isMain) => { if (isMain) syncUA(url); });
    contents.on("will-redirect", (_ev, url) => syncUA(url));
  }
  if (type === "webview" || type === "window") {
    contents.on("context-menu", (_ev, params) => {
      // plain right-click on a web page -> page tools menu (drawn by the UI)
      if (type === "webview" && !params.isEditable && !params.linkURL && !(params.selectionText || "").trim() && (!params.mediaType || params.mediaType === "none")) {
        const h = hostOf(contents);
        if (h) { h.send("page-menu", { id: contents.id, x: params.x, y: params.y }); return; }
      }
      const tpl = buildContextMenu(contents, params, type === "webview");
      if (type === "window" && !params.isEditable) return;
      if (tpl.length) Menu.buildFromTemplate(tpl).popup({ window: (hostOf(contents) && BrowserWindow.fromWebContents(hostOf(contents))) || win });
    });
  }
  if (type === "webview") {
    // blank-page rescue: if a page finishes loading with nothing visible, stop filtering that site and reload once
    // debug log: what failed on Google pages -> nimbus-debug.log in the app's data folder
    {
      const dbg = (m) => { try { fs.appendFileSync(DEBUG_LOG, new Date().toISOString() + " " + m + "\n"); } catch (e) {} };
      const isG = () => { try { return /(^|\.)(google|youtube|gstatic)\.[a-z.]+$/i.test(new URL(contents.getURL()).hostname); } catch (e) { return false; } };
      contents.on("did-fail-load", (_e, code, desc, url, main) => { if (code !== -3) dbg("FAIL " + code + " " + desc + " main=" + main + " " + url); });
      contents.on("did-navigate", (_e, url, code) => { if (isG() || /google/.test(url)) dbg("NAV " + code + " " + url + " UA=" + contents.getUserAgent().slice(0, 60)); });
      contents.on("console-message", (_e, lvl, msg, line, src) => { if (lvl >= 2 && isG() && !/Electron Security Warning/.test(msg)) dbg("CONSOLE " + msg.slice(0, 200) + " @" + String(src).slice(0, 80)); });
      contents.on("render-process-gone", (_e, d) => dbg("CRASH " + JSON.stringify(d)));
    }
    // Google's "Redirecting you to ..." page sometimes never follows its own redirect: follow it ourselves
    contents.on("did-finish-load", () => {
      setTimeout(async () => {
        try {
          if (contents.isDestroyed()) return;
          const h = new URL(contents.getURL()).hostname;
          if (!/(^|\.)google\.[a-z.]+$/i.test(h)) return;
          const t = await contents.executeJavaScript(`(document.body&&document.body.innerText||"").slice(0,300)`);
          const m = /^\s*Redirecting you to\s+(\S+)/i.exec(t || "");
          if (m) { const u = new URL(/^https?:/i.test(m[1]) ? m[1] : "https://" + m[1]); u.protocol = "https:"; contents.loadURL(u.toString()); }
        } catch (e) {}
      }, 1500);
    });
    contents.on("did-finish-load", () => {
      setTimeout(async () => {
        try {
          if (contents.isDestroyed() || contents.isLoading()) return;
          const u = new URL(contents.getURL());
          if (!/^https?:$/.test(u.protocol) || adHealed.has(u.hostname) || (!cfg.adblock && !cfg.blockTrackers)) return;
          const blank = await contents.executeJavaScript(`(function(){var b=document.body;if(!b)return true;var cs=getComputedStyle(b),hs=getComputedStyle(document.documentElement);if(cs.display==="none"||hs.display==="none"||cs.visibility==="hidden")return true;if((b.innerText||"").trim().length>0)return false;return !b.querySelector("img,video,canvas,svg,iframe,input,embed,object,audio");})()`);
          if (blank) { adHealed.add(u.hostname); saveHeal(); contents.reloadIgnoringCache(); }
        } catch (e) {}
      }, 3500);
    });
    try { contents.setWebRTCIPHandlingPolicy(rtcPolicy()); } catch (e) {}
    contents.on("before-input-event", (ev, input) => {
      if (input.type !== "keyDown") return;
      const ctrl = input.control || input.meta;
      const k = String(input.key || "").toLowerCase();
      const dev = input.key === "F12" || (ctrl && input.shift && !input.alt && k === "i");
      const sh = ctrl && input.shift && !input.alt && ["t", "a", "b"].includes(k);
      const tm = !ctrl && input.shift && !input.alt && input.key === "Escape";
      if (dev || sh || tm || (ctrl && !input.shift && !input.alt && ["t", "w", "l", "r", "f", "h", "j", "d", "o", ","].includes(k)) || (input.alt && !ctrl && input.key === "Home")) {
        ev.preventDefault();
        const h = hostOf(contents);
        if (h) h.send("shortcut", { key: dev ? "F12" : input.key, alt: !!input.alt, shift: sh || tm });
      }
    });
    contents.setWindowOpenHandler(({ url }) => {
      // Google sign-in links open as a normal new tab in Nimbus instead of a popup window
      const h = hostOf(contents);
      if (h) h.send("open-url", url === "about:blank" ? "about:blank" : url);
      return { action: "deny" };
    });
  }
});

// ---------- loading screen ----------
let splash = null, splashAt = 0;
function showSplash() {
  try {
    splash = new BrowserWindow({
      width: 380, height: 300, frame: false, resizable: false, movable: true,
      minimizable: false, maximizable: false, fullscreenable: false, skipTaskbar: true,
      alwaysOnTop: true, center: true, show: false,
      backgroundColor: nativeTheme.shouldUseDarkColors ? "#1c1c1e" : "#ffffff",
      icon: APP_ICON.isEmpty() ? undefined : APP_ICON,
    });
    splashAt = Date.now();
    splash.once("ready-to-show", () => { if (splash && !splash.isDestroyed()) splash.show(); });
    splash.on("closed", () => { splash = null; });
    splash.loadFile(path.join(__dirname, "splash.html")).catch(() => {});
  } catch (e) { splash = null; }
}
// installer-style status line on the loading screen (each message stays up briefly so it can be read)
const withTimeout = (p, ms) => Promise.race([p, new Promise((r) => setTimeout(r, ms))]);
async function status(text, pct) {
  console.log("[startup]", text);
  if (!splash || splash.isDestroyed()) return;
  try {
    if (splash.webContents.isLoading()) {
      await new Promise((r) => { splash.webContents.once("did-finish-load", r); setTimeout(r, 1500); });
    }
    if (splash && !splash.isDestroyed()) await withTimeout(splash.webContents.executeJavaScript("setStatus(" + JSON.stringify(text) + "," + pct + ")"), 1500);
  } catch (e) {}
  await new Promise((r) => setTimeout(r, 300));
}
// run one startup step: show its message, give it at most `ms` to finish, and carry on even if it fails
async function step(text, pct, fn, ms) {
  await status(text, pct);
  try { await withTimeout(Promise.resolve(fn()), ms || 10000); }
  catch (e) { console.log("[startup] step failed -", text, "-", (e && e.stack) || e); }
}
function closeSplash() {
  if (splash && !splash.isDestroyed()) splash.close();
  splash = null;
}
function closeLoading() { closeSplash(); }
// show the first window only when it is fully loaded; keep the loading screen up for at least ~1.5s
function revealFirst(w) {
  let done = false;
  const go = () => {
    if (done || w.isDestroyed()) return;
    done = true;
    const wait = Math.max(0, 1500 - (Date.now() - splashAt));
    setTimeout(() => {
      if (w.isDestroyed()) { closeLoading(); return; }
      w.show(); w.focus(); closeLoading();
    }, splash ? wait : 0);
  };
  w.once("ready-to-show", go);
  w.webContents.once("did-finish-load", () => setTimeout(go, 800));
  w.webContents.once("did-fail-load", go);
  setTimeout(go, 12000); // safety net: never leave the user stuck on the loading screen
}

// ---------- login screen (username + password) ----------
// login.json (per profile, in the user-data folder) is   { user, salt, hash, fails, until }   or   { skip: true }
const loginPath = () => path.join(app.getPath("userData"), "login.json");
function loginRead() { try { return JSON.parse(fs.readFileSync(loginPath(), "utf8")); } catch (e) { return null; } }
function loginWrite(o) {
  try { fs.mkdirSync(path.dirname(loginPath()), { recursive: true }); fs.writeFileSync(loginPath(), JSON.stringify(o)); return true; }
  catch (e) { console.log("[login] could not save:", e && e.message); return false; }
}
const loginHash = (pw, salt) => crypto.scryptSync(String(pw), Buffer.from(salt, "hex"), 64).toString("hex");
// one-time setup: the login screen only appears until a username + password has been created (or skipped); after that Nimbus opens straight away
const loginRequired = () => !loginRead();
const loginWait = (c) => (c && c.until > Date.now() ? Math.ceil((c.until - Date.now()) / 1000) : 0);
const fromLogin = (e) => fromHost(e);   // only the app window (index.html) may use the login calls
function loginPass() { appLocked = false; }
const sameText = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

// checks username + password and applies the wrong-try lockout
function loginCheck(c, user, pw) {
  if (!c || !c.hash || typeof pw !== "string" || !pw.length || pw.length > 256) return { ok: false };
  const wait = loginWait(c);
  if (wait > 0) return { ok: false, wait };
  let passOk = false;
  try { passOk = crypto.timingSafeEqual(Buffer.from(loginHash(pw, c.salt), "hex"), Buffer.from(c.hash, "hex")); } catch (x) {}
  // (an older login.json without a username only needs the password)
  const userOk = !c.user || (typeof user === "string" && sameText(user.trim().toLowerCase(), String(c.user).trim().toLowerCase()));
  if (passOk && userOk) { loginWrite({ ...c, fails: 0, until: 0 }); return { ok: true }; }
  const fails = (c.fails || 0) + 1;
  // after 3 wrong tries: wait 5s, then 10s, 20s ... up to 5 minutes (survives restarting the app)
  const secs = fails >= 3 ? Math.min(300, 5 * Math.pow(2, fails - 3)) : 0;
  loginWrite({ ...c, fails, until: secs ? Date.now() + secs * 1000 : 0 });
  return { ok: false, wait: secs };
}

ipcMain.handle("login-status", (e) => {
  if (!fromLogin(e)) return null;
  const c = loginRead();
  return { locked: appLocked, mode: c && c.hash ? "login" : "setup", hasUser: !!(c && c.user), wait: loginWait(c), file: loginPath() };
});
// first run only: create the username + password
ipcMain.handle("login-setup", (e, user, pw) => {
  if (!appLocked || !fromLogin(e) || typeof user !== "string" || typeof pw !== "string") return { ok: false };
  const u = user.trim();
  if (!u.length || u.length > 64 || pw.length < 4 || pw.length > 256) return { ok: false };
  const c = loginRead();
  if (c && c.hash) return { ok: false };
  const salt = crypto.randomBytes(16).toString("hex");
  if (!loginWrite({ user: u, salt, hash: loginHash(pw, salt), fails: 0, until: 0 })) return { ok: false };
  loginPass();
  return { ok: true };
});
// first run only: no login
ipcMain.handle("login-skip", (e) => {
  if (!appLocked || !fromLogin(e)) return { ok: false };
  const c = loginRead();
  if (c && c.hash) return { ok: false };
  loginWrite({ skip: true });
  loginPass();
  return { ok: true };
});
ipcMain.handle("login-submit", (e, user, pw) => {
  if (!appLocked || !fromLogin(e)) return { ok: false };
  const v = loginCheck(loginRead(), user, pw);
  if (v.ok) { loginPass(); return { ok: true }; }
  return v.wait ? { ok: false, wait: v.wait } : { ok: false };
});
ipcMain.handle("login-user", (e) => { if (!fromLogin(e) || appLocked) return ""; const c = loginRead(); return (c && typeof c.user === "string") ? c.user : ""; });
ipcMain.handle("login-quit", (e) => { if (fromLogin(e)) app.quit(); });

app.whenReady().then(async () => {
  if (!gotLock) { app.quit(); return; }
  showSplash();
  await status("Starting Nimbus…", 5);
  if (components && components.whenReady) {
    await step("Loading media components…", 15, () => components.whenReady().catch((e) => console.log("Widevine not ready:", e && e.message)), 15000);
  }
  await step("Unlocking saved data…", 35, () => { loadPasswords(); scheduleSync(); });
  await step("Loading settings…", 50, () => loadProxy());
  await step("Starting the ad blocker…", 65, () => { adInit(); ensureNova(session.defaultSession); });
  await step("Preparing downloads…", 78, () => { hookCast(session.defaultSession); hookDownloads(session.defaultSession); installFilters(session.defaultSession); loadDownloads(); });
  await step("Connecting…", 88, () => applyProxy(session.defaultSession), 8000);
  try { Menu.setApplicationMenu(null); } catch (e) {}
  appLocked = loginRequired();   // the login screen is part of the main window (index.html)
  await status("Opening Nimbus…", 96);
  try {
    createWindow({ first: true });
    if (pendingUrl) {
      const u = pendingUrl; pendingUrl = "";
      win.webContents.once("did-finish-load", () => win.webContents.send("open-url", u, false));
    }
  } catch (e) {
    console.log("[startup] could not open the window:", (e && e.stack) || e);
    closeLoading();
  }
});
app.on("window-all-closed", () => app.quit());
// ---- Automatic updates (checks GitHub Releases for higamer769/nimbus) ----
const UPDATE_REPO = "higamer769/nimbus";
const UPDATE_API = "https://api.github.com/repos/" + UPDATE_REPO + "/releases/latest";
let pendingUpdatePath = null, pendingUpdateVersion = null, updateChecking = false;
function cmpVer(a, b) {
  const pa = String(a).replace(/^v/i, "").split(".").map(n => parseInt(n, 10) || 0);
  const pb = String(b).replace(/^v/i, "").split(".").map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const x = pa[i] || 0, y = pb[i] || 0; if (x !== y) return x - y; }
  return 0;
}
function ghGet(url) {
  return new Promise((resolve, reject) => {
    const req = net.request({ method: "GET", url });
    req.setHeader("User-Agent", "Nimbus-Updater");
    req.setHeader("Accept", "application/vnd.github+json");
    let body = "";
    req.on("response", (res) => {
      if (res.statusCode < 200 || res.statusCode >= 300) { reject(new Error("HTTP " + res.statusCode)); return; }
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve(body));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end();
  });
}
function downloadToFile(url, dest) {
  return new Promise((resolve, reject) => {
    const req = net.request({ method: "GET", url });
    req.setHeader("User-Agent", "Nimbus-Updater");
    req.on("response", (res) => {
      if (res.statusCode < 200 || res.statusCode >= 300) { reject(new Error("HTTP " + res.statusCode)); return; }
      const out = fs.createWriteStream(dest);
      res.on("data", (c) => out.write(c));
      res.on("end", () => out.end(() => resolve()));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end();
  });
}
async function checkForUpdate() {
  if (!app.isPackaged || updateChecking || pendingUpdatePath) return;
  updateChecking = true;
  try {
    const body = await ghGet(UPDATE_API);
    const rel = JSON.parse(body);
    const remote = String((rel && rel.tag_name) || "").replace(/^v/i, "");
    const current = app.getVersion();
    if (!remote || cmpVer(remote, current) <= 0) return;
    const asset = (rel.assets || []).find((a) => /nimbus\.exe$/i.test(a.name));
    if (!asset) return;
    const dest = path.join(app.getPath("temp"), "Nimbus-update-" + remote + ".exe");
    await downloadToFile(asset.browser_download_url, dest);
    const st = fs.statSync(dest);
    if (!st.size || st.size < 1024 * 1024) { try { fs.unlinkSync(dest); } catch (e) {} return; }
    pendingUpdatePath = dest; pendingUpdateVersion = remote;
    try { if (win && !win.isDestroyed()) win.webContents.send("update-ready", remote); } catch (e) {}
  } catch (e) {
    console.log("[update] check failed:", e && e.message);
  } finally {
    updateChecking = false;
  }
}
let updateApplyScheduled = false;
function scheduleUpdateSwap(relaunch) {
  if (!pendingUpdatePath || updateApplyScheduled) return;
  updateApplyScheduled = true;
  try {
    const exe = process.execPath;
    const upd = pendingUpdatePath;
    const bat = path.join(app.getPath("temp"), "nimbus-apply-update.bat");
    const script = [
      "@echo off",
      "setlocal",
      "set TARGET=" + exe,
      "set SOURCE=" + upd,
      ":wait",
      "ping -n 2 127.0.0.1 >nul",
      '(copy /y "%SOURCE%" "%TARGET%" >nul 2>&1) || goto wait',
      'del "%SOURCE%" >nul 2>&1',
      (relaunch ? 'start "" "%TARGET%"' : "rem no relaunch"),
      "exit"
    ].join("\r\n");
    fs.writeFileSync(bat, script, "utf8");
    spawn("cmd.exe", ["/c", bat], { detached: true, stdio: "ignore" }).unref();
  } catch (e) { console.log("[update] apply failed:", e && e.message); }
}
app.whenReady().then(() => { setTimeout(checkForUpdate, 20000); setInterval(checkForUpdate, 4 * 60 * 60 * 1000); });
ipcMain.handle("update-restart-now", () => { if (pendingUpdatePath) { scheduleUpdateSwap(true); app.quit(); } });
app.on("before-quit", () => { if (pendingUpdatePath) scheduleUpdateSwap(false); });

