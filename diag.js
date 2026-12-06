// Nimbus crash diagnostics + DNS-over-HTTPS (works around broken Windows DNS) - writes diag-log.txt next to main.js
const { app } = require("electron");
const fs = require("fs"), path = require("path");
const F = path.join(__dirname, "diag-log.txt");
const L = (m) => { console.log("[diag]", m); try { fs.appendFileSync(F, new Date().toISOString() + " " + m + "\n"); } catch (e) {} };
L("===== diag started =====");
process.on("uncaughtException", (e) => L("uncaughtException " + ((e && e.stack) || e)));
process.on("unhandledRejection", (e) => L("unhandledRejection " + ((e && e.stack) || e)));
process.on("exit", (c) => L("process exit, code " + c));
app.on("before-quit", () => L("before-quit"));
app.on("will-quit", () => L("will-quit"));
app.on("window-all-closed", () => L("window-all-closed"));
app.on("render-process-gone", (_e, wc, d) => L("render-process-gone " + JSON.stringify(d)));
app.on("child-process-gone", (_e, d) => L("child-process-gone " + JSON.stringify(d)));
app.on("browser-window-created", (_e, w) => {
  L("window created id=" + w.id);
  w.on("close", () => L("window close id=" + w.id));
  w.on("closed", () => L("window closed id=" + w.id));
  w.on("unresponsive", () => L("window unresponsive id=" + w.id));
});
app.on("web-contents-created", (_e, c) => {
  let t = "?"; try { t = c.getType(); } catch (e) {}
  L("webcontents created type=" + t);
  c.on("render-process-gone", (_ev, d) => L("render-process-gone type=" + t + " " + JSON.stringify(d)));
  c.on("did-fail-load", (_ev, code, desc, url) => L("did-fail-load type=" + t + " " + code + " " + desc + " " + String(url).slice(0, 120)));
  c.on("did-finish-load", () => L("did-finish-load type=" + t));
  c.on("destroyed", () => L("webcontents destroyed type=" + t));
  if (t === "window") {
    c.on("will-attach-webview", (_ev, wp, params) => {
      try {
        L("attach webview params: " + JSON.stringify(params).slice(0, 300) + " prefs.plugins=" + wp.plugins);
        if (SKIP.includes("plugins")) { delete params.plugins; wp.plugins = false; L("webview: plugins off"); }
        if (SKIP.includes("popups")) { delete params.allowpopups; L("webview: allowpopups off"); }
        if (SKIP.includes("partition")) { params.partition = "persist:diagtest"; L("webview: partition swapped"); }
      } catch (e) { L("attach patch failed " + e.message); }
    });
  }
});

// ---- crash bisecting: NB_SKIP=gpu,blink,preload,webreq,ext switches off one suspect at a time ----
const SKIP = (process.env.NB_SKIP || "").split(",").map((x) => x.trim()).filter(Boolean);
if (SKIP.length) L("NB_SKIP = " + SKIP.join(","));
if (SKIP.includes("gpu")) app.disableHardwareAcceleration = () => L("skipped disableHardwareAcceleration");
if (SKIP.includes("blink")) {
  const o = app.commandLine.appendSwitch.bind(app.commandLine);
  app.commandLine.appendSwitch = (k, v) => { if (k === "disable-blink-features") { L("skipped switch " + k); return; } return v === undefined ? o(k) : o(k, v); };
}
app.whenReady().then(() => {
  const { session } = require("electron");
  const ds = session.defaultSession;
  try { if (SKIP.includes("preload")) { Object.getPrototypeOf(ds).setPreloads = () => L("skipped setPreloads"); } } catch (e) { L("preload patch failed " + e.message); }
  try {
    if (SKIP.includes("webreq")) {
      const P = Object.getPrototypeOf(ds.webRequest);
      for (const n of ["onBeforeRequest", "onBeforeSendHeaders", "onHeadersReceived", "onSendHeaders", "onBeforeRedirect", "onErrorOccurred", "onCompleted", "onResponseStarted"]) P[n] = () => {};
      L("webRequest handlers disabled");
    }
  } catch (e) { L("webreq patch failed " + e.message); }
  try {
    if (SKIP.includes("ext") && ds.extensions) { Object.getPrototypeOf(ds.extensions).loadExtension = async () => { throw new Error("skipped by diag"); }; L("loadExtension disabled"); }
  } catch (e) { L("ext patch failed " + e.message); }
});

// Look up website names over HTTPS (Cloudflare / Google) instead of Windows DNS
app.whenReady().then(() => {
  try {
    app.configureHostResolver({
      enableBuiltInResolver: true,
      secureDnsMode: "secure",
      secureDnsServers: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    });
    L("DNS-over-HTTPS enabled");
  } catch (e) { L("DoH setup failed: " + (e && e.message)); }
});
