// Minimal test: does this Electron build survive a <webview> at all?
const { app, BrowserWindow } = require("electron");
app.whenReady().then(() => {
  const w = new BrowserWindow({ width: 1000, height: 700, webPreferences: { webviewTag: true } });
  const html = '<body style="margin:0"><webview src="https://example.com" partition="persist:test" style="width:100vw;height:100vh"></webview></body>';
  w.loadURL("data:text/html," + encodeURIComponent(html));
});
app.on("window-all-closed", () => app.quit());
