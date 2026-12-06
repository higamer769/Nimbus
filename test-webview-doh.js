// Same test, but Electron looks up names through Cloudflare DNS-over-HTTPS instead of Windows DNS
const { app, BrowserWindow } = require("electron");
app.whenReady().then(() => {
  try {
    app.configureHostResolver({
      enableBuiltInResolver: true,
      secureDnsMode: "secure",
      secureDnsServers: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    });
    console.log("DoH resolver configured");
  } catch (e) { console.log("configureHostResolver failed:", e && e.message); }
  const w = new BrowserWindow({ width: 1000, height: 700, webPreferences: { webviewTag: true } });
  const html = '<body style="margin:0"><webview src="https://example.com" partition="persist:test" style="width:100vw;height:100vh"></webview></body>';
  w.loadURL("data:text/html," + encodeURIComponent(html));
});
app.on("window-all-closed", () => app.quit());
