// Runs before Google's page loads: keeps the page invisible until the Nimbus styling is applied (no flash of plain Google).
try {
  var l = location;
  if (/^(www\.)?google\.[a-z.]+$/i.test(l.hostname) && l.pathname === "/search") {
    var add = function () {
      var r = document.documentElement;
      if (!r) return false;
      var s = document.createElement("style");
      s.id = "nbh-hide";
      s.textContent = "html{opacity:0!important}";
      r.appendChild(s);
      setTimeout(function () { var e = document.getElementById("nbh-hide"); if (e) e.remove(); }, 3000); // safety: never stay hidden
      return true;
    };
    if (!add()) {
      var o = new MutationObserver(function () { if (add()) o.disconnect(); });
      o.observe(document, { childList: true });
    }
  }
} catch (e) {}

// ---------- ad blocker: hide ad boxes and run YouTube/anti-adblock scriptlets (filters live in the Nimbus main process) ----------
try {
  if (/^https?:$/.test(location.protocol) && window === window.top) {
    var ipcA = require("electron").ipcRenderer, wfA = require("electron").webFrame;
    var styleEl = null;
    var addCss = function (css) {
      if (!css) return;
      var put = function () {
        var r = document.documentElement;
        if (!r) return false;
        if (!styleEl || !styleEl.isConnected) { styleEl = document.createElement("style"); styleEl.setAttribute("data-nimbus-ads", ""); r.appendChild(styleEl); }
        styleEl.appendChild(document.createTextNode(css + "\n"));
        return true;
      };
      if (!put()) { var ob = new MutationObserver(function () { if (put()) ob.disconnect(); }); ob.observe(document, { childList: true }); }
    };
    // 1) rules for this site, applied before the page paints
    var base = null;
    try { base = ipcA.sendSync("ad-base", location.href); } catch (e) {}
    if (base) {
      addCss(base.styles);
      (base.scripts || []).forEach(function (sc) { try { wfA.executeJavaScript(sc); } catch (e) {} });
    }
    // 2) generic rules that depend on the classes / ids / links actually present in the page
    if (base) {
      var seenC = Object.create(null), seenI = Object.create(null), seenH = Object.create(null), timerA = null;
      var scan = function (root) {
        var cl = [], ids = [], hr = [];
        var els = root.querySelectorAll ? root.querySelectorAll("[class],[id],a[href]") : [];
        var all = root.nodeType === 1 ? [root].concat(Array.prototype.slice.call(els, 0, 4000)) : Array.prototype.slice.call(els, 0, 4000);
        for (var i = 0; i < all.length; i++) {
          var el = all[i];
          if (el.classList) for (var k = 0; k < el.classList.length; k++) { var c = el.classList[k]; if (!seenC[c]) { seenC[c] = 1; cl.push(c); } }
          if (el.id && !seenI[el.id]) { seenI[el.id] = 1; ids.push(el.id); }
          if (el.tagName === "A") { var h = el.getAttribute("href"); if (h && !seenH[h]) { seenH[h] = 1; hr.push(h); } }
        }
        if (cl.length || ids.length || hr.length) {
          ipcA.invoke("ad-dom", { classes: cl, ids: ids, hrefs: hr }).then(function (r) { if (r && r.styles) addCss(r.styles); }).catch(function () {});
        }
      };
      var pend = [];
      var flush = function () { timerA = null; var n = pend.splice(0, 200); n.forEach(function (x) { if (x.isConnected) scan(x); }); if (pend.length) timerA = setTimeout(flush, 300); };
      var startScan = function () {
        scan(document.documentElement || document);
        new MutationObserver(function (ms) {
          ms.forEach(function (m) { m.addedNodes.forEach(function (n) { if (n.nodeType === 1) pend.push(n); }); if (m.type === "attributes" && m.target.nodeType === 1) pend.push(m.target); });
          if (pend.length > 2000) pend = pend.slice(-500);
          if (!timerA) timerA = setTimeout(flush, 300);
        }).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "id"] });
      };
      if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", startScan); else startScan();
    }
    // 3) YouTube: skip video ads that slip past the filter lists
    if (/(^|\.)youtube\.com$/.test(location.hostname) && base) {
      var ytFix = false;
      setInterval(function () {
        try {
          var pl = document.querySelector(".html5-video-player.ad-showing, .html5-video-player.ad-interrupting");
          var v = document.querySelector(".html5-video-player video");
          if (!pl) { if (ytFix && v) { v.muted = false; v.playbackRate = 1; ytFix = false; } return; }
          var sk = document.querySelector(".ytp-skip-ad-button, .ytp-ad-skip-button, .ytp-ad-skip-button-modern");
          if (sk) (sk.closest("button") || sk).click();
          if (v && isFinite(v.duration) && v.duration > 0) { ytFix = true; v.muted = true; v.playbackRate = 16; v.currentTime = Math.max(0, v.duration - 0.1); }
          var cl = document.querySelector(".ytp-ad-overlay-close-button");
          if (cl) cl.click();
        } catch (e) {}
      }, 400);
    }
  }
} catch (e) {}

// ---------- saved logins + address autofill (talks to the Nimbus window; never exposes anything to the page) ----------
try {
  if (/^https?:$/.test(location.protocol) && window === window.top) {
    var ipc = require("electron").ipcRenderer;
    // "Really visible": real size, on screen, not faded out, and not covered. Stops pages from hiding fields
    // that would be filled or captured without the user seeing them.
    var visible = function (el) {
      if (!el || !el.getBoundingClientRect) return false;
      var r = el.getBoundingClientRect();
      if (r.width < 8 || r.height < 8) return false;
      if (r.right <= 0 || r.bottom <= 0 || r.left >= innerWidth || r.top >= innerHeight) return false;
      for (var n = el, i = 0; n && n.nodeType === 1 && i < 12; n = n.parentElement, i++) {
        var s = getComputedStyle(n);
        if (s.visibility === "hidden" || s.display === "none" || parseFloat(s.opacity) < 0.3) return false;
        if (n.getAttribute && n.getAttribute("inert") !== null) return false;
      }
      var cx = Math.min(innerWidth - 1, Math.max(0, r.left + r.width / 2)), cy = Math.min(innerHeight - 1, Math.max(0, r.top + r.height / 2));
      var top = document.elementFromPoint(cx, cy);
      return !!top && (top === el || el.contains(top) || (top.closest && top.closest("label") && el.labels && Array.prototype.indexOf.call(el.labels, top.closest("label")) >= 0));
    };
    var setVal = function (el, v) {
      try {
        var proto = el.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
        var d = Object.getOwnPropertyDescriptor(proto, "value");
        if (d && d.set) d.set.call(el, v); else el.value = v;
      } catch (e) { el.value = v; }
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    };
    var passFields = function (root) {
      return Array.prototype.filter.call((root || document).querySelectorAll('input[type="password"]'), visible);
    };
    // the chip is a normal element in the page, so before honouring a click make sure the page hasn't hidden, faded, moved or covered it
    var chipSafe = function (h, ev) {
      if (!ev.isTrusted || !h || h.style.display !== "block") return false;
      var r = h.getBoundingClientRect();
      if (r.width < 60 || r.width > 260 || r.height < 18 || r.height > 60) return false;
      for (var n = h, i = 0; n && n.nodeType === 1 && i < 6; n = n.parentElement, i++) {
        var s = getComputedStyle(n);
        if (parseFloat(s.opacity) < 0.99 || s.visibility !== "visible" || (s.transform && s.transform !== "none") || (s.filter && s.filter !== "none") || s.clipPath !== "none") return false;
      }
      var t = document.elementFromPoint(ev.clientX, ev.clientY);
      return t === h;
    };
    var userFieldFor = function (pw) {
      var scope = pw.form || document;
      var all = Array.prototype.filter.call(scope.querySelectorAll("input"), function (i) {
        return visible(i) && /^(text|email|tel|)$/i.test(i.type || "");
      });
      var best = null;
      for (var i = 0; i < all.length; i++) {
        if (all[i].compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) best = all[i];
      }
      return best;
    };
    // --- capture ---
    var lastSent = "";
    var capture = function (e) {
      var form = e && e.target && e.target.closest ? e.target.closest("form") : null;
      var pws = passFields(form || document);
      for (var i = 0; i < pws.length; i++) {
        var pw = pws[i];
        if (!pw.value) continue;
        var u = userFieldFor(pw);
        var msg = { origin: location.origin, user: (u ? u.value : "").slice(0, 200), pass: pw.value.slice(0, 1000) };
        var key = msg.origin + "\n" + msg.user + "\n" + msg.pass;
        if (key === lastSent) return;
        lastSent = key;
        ipc.sendToHost("pw-capture", msg);
        return;
      }
    };
    document.addEventListener("submit", function (e) { if (e.isTrusted) capture(e); }, true);
    document.addEventListener("keydown", function (e) {
      if (e.isTrusted && e.key === "Enter" && e.target && e.target.tagName === "INPUT") capture(e);
    }, true);
    document.addEventListener("click", function (e) {
      var b = e.target && e.target.closest && e.target.closest('button,input[type="submit"],input[type="button"],[role="button"],a');
      if (e.isTrusted && b && passFields(b.form || document).some(function (p) { return p.value; })) capture(e);
    }, true);
    // --- fill ---
    var asked = false;
    var askForLogin = function () {
      if (asked || !passFields().length) return;
      asked = true;
      ipc.sendToHost("pw-request", { origin: location.origin });
    };
    var timer = null;
    var kick = function () { clearTimeout(timer); timer = setTimeout(askForLogin, 350); };
    document.addEventListener("DOMContentLoaded", kick);
    window.addEventListener("load", kick);
    new MutationObserver(function () { if (!asked) kick(); }).observe(document, { childList: true, subtree: true });
    ipc.on("pw-fill", function (_e, d) {
      if (!d || d.origin !== location.origin) return;
      var pws = passFields();
      if (!pws.length) return;
      var pw = pws[0], u = userFieldFor(pw);
      if (u && d.user) setVal(u, d.user);
      setVal(pw, d.pass || "");
      lastSent = location.origin + "\n" + (d.user || "") + "\n" + (d.pass || "");
    });
    // Saved logins are never filled automatically: a "Fill saved login" button (inside a closed shadow root the page can't see)
    // appears next to the sign-in field, and only a real click on it asks the Nimbus window to fill.
    var availFill = false, lhost = null, lfor = null;
    var hideL = function () { if (lhost) lhost.style.display = "none"; };
    var showL = function (el) {
      if (!availFill) return;
      if (!lhost) {
        lhost = document.createElement("div");
        lhost.style.cssText = "position:fixed!important;z-index:2147483647!important;display:none;left:0;top:0;opacity:1!important;transform:none!important;filter:none!important;pointer-events:auto!important;visibility:visible!important";
        var sh2 = lhost.attachShadow({ mode: "closed" });
        var lb = document.createElement("button");
        lb.type = "button";
        lb.style.cssText = "all:initial;font:600 13px system-ui,Segoe UI,sans-serif;background:#111;color:#fff;border-radius:999px;padding:7px 14px;cursor:pointer;box-shadow:0 4px 14px rgba(0,0,0,.3)";
        lb.textContent = "Fill saved login";
        lb.addEventListener("mousedown", function (ev) { ev.preventDefault(); });
        lb.addEventListener("click", function (ev) { if (chipSafe(lhost, ev)) { ipc.sendToHost("pw-fill-click", { origin: location.origin }); hideL(); } });
        sh2.appendChild(lb);
        (document.body || document.documentElement).appendChild(lhost);
      }
      var r = el.getBoundingClientRect();
      lhost.style.left = Math.max(4, Math.min(r.left, innerWidth - 170)) + "px";
      lhost.style.top = Math.min(innerHeight - 40, r.bottom + 4) + "px";
      lhost.style.display = "block";
    };
    var isLoginField = function (el) {
      if (!el || el.tagName !== "INPUT") return false;
      if (el.type === "password") return true;
      var pws = passFields();
      return pws.some(function (p) { return userFieldFor(p) === el; });
    };
    ipc.on("pw-avail", function () { availFill = true; var a = document.activeElement; if (isLoginField(a)) { lfor = a; showL(a); } });
    document.addEventListener("focusin", function (e) { if (availFill && isLoginField(e.target)) { lfor = e.target; showL(e.target); } else hideL(); });
    document.addEventListener("focusout", function () { setTimeout(function () { if (!isLoginField(document.activeElement)) hideL(); }, 150); });
    window.addEventListener("scroll", hideL, true);

    // --- strong password suggestion on sign-up / change-password forms (generated here with crypto.getRandomValues) ---
    var genPw = function (n) {
      var sets = ["abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "!@#$%^&*-_=+?"], all = sets.join("");
      var rnd = function (m) { var lim = Math.floor(4294967296 / m) * m, a = new Uint32Array(1); do { crypto.getRandomValues(a); } while (a[0] >= lim); return a[0] % m; };
      var out = sets.map(function (x) { return x[rnd(x.length)]; });
      while (out.length < n) out.push(all[rnd(all.length)]);
      for (var i = out.length - 1; i > 0; i--) { var j = rnd(i + 1), t = out[i]; out[i] = out[j]; out[j] = t; }
      return out.join("");
    };
    var isNewPw = function (el) {
      if (!el || el.tagName !== "INPUT" || el.type !== "password") return false;
      var ac = (el.getAttribute("autocomplete") || "").toLowerCase();
      if (ac === "new-password") return true;
      if (ac === "current-password") return false;
      return passFields(el.form || document).length >= 2;
    };
    var shost = null, sfor = null;
    var hideS = function () { if (shost) shost.style.display = "none"; };
    var showS = function (el) {
      if (!shost) {
        shost = document.createElement("div");
        shost.style.cssText = "position:fixed!important;z-index:2147483647!important;display:none;left:0;top:0;opacity:1!important;transform:none!important;filter:none!important;pointer-events:auto!important;visibility:visible!important";
        var sh3 = shost.attachShadow({ mode: "closed" });
        var sb = document.createElement("button");
        sb.type = "button";
        sb.style.cssText = "all:initial;font:600 13px system-ui,Segoe UI,sans-serif;background:#111;color:#fff;border-radius:999px;padding:7px 14px;cursor:pointer;box-shadow:0 4px 14px rgba(0,0,0,.3)";
        sb.textContent = "Suggest strong password";
        sb.addEventListener("mousedown", function (ev) { ev.preventDefault(); });
        sb.addEventListener("click", function (ev) {
          if (!chipSafe(shost, ev) || !sfor) return;
          var pw = genPw(20);
          passFields(sfor.form || document).forEach(function (f) { setVal(f, pw); });
          hideS();
        });
        sh3.appendChild(sb);
        (document.body || document.documentElement).appendChild(shost);
      }
      var r = el.getBoundingClientRect();
      shost.style.left = Math.max(4, Math.min(r.left, innerWidth - 220)) + "px";
      shost.style.top = Math.min(innerHeight - 40, r.bottom + 4) + "px";
      shost.style.display = "block";
    };
    document.addEventListener("focusin", function (e) { if (isNewPw(e.target) && !e.target.value) { sfor = e.target; showS(e.target); } else hideS(); });
    document.addEventListener("focusout", function () { setTimeout(function () { if (!isNewPw(document.activeElement)) hideS(); }, 150); });
    window.addEventListener("scroll", hideS, true);

    // --- address autofill ---
    var TOK = [
      ["given-name", /(first|given|fname).*name|^fname$|^first$/i], ["family-name", /(last|family|sur|lname).*name|^lname$|^last$/i],
      ["email", /e-?mail/i], ["tel", /phone|mobile|^tel/i], ["organization", /company|organi[sz]ation/i],
      ["address-line1", /address.*(1|one|line)|^address$|street/i], ["address-line2", /address.*(2|two)|apt|suite|unit/i],
      ["address-level2", /^city$|town/i], ["address-level1", /state|province|region/i], ["postal-code", /zip|postal|post.?code/i], ["country", /country/i]
    ];
    var tokenOf = function (el) {
      var a = (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).pop();
      for (var i = 0; i < TOK.length; i++) if (a === TOK[i][0]) return a;
      if (a === "name") return "name";
      if (el.type === "password" || el.type === "hidden" || el.type === "checkbox" || el.type === "radio") return "";
      var hays = [el.name, el.id, el.placeholder, el.getAttribute("aria-label")];
      for (var j = 0; j < TOK.length; j++) for (var k = 0; k < hays.length; k++) if (hays[k] && TOK[j][1].test(hays[k])) return TOK[j][0];
      return "";
    };
    var host = null, chip = null, chipFor = null, addr = null, addrAsked = false;
    var hideChip = function () { if (host) host.style.display = "none"; };
    var showChip = function (el) {
      if (!addr) return;
      if (!host) {
        host = document.createElement("div");
        host.style.cssText = "position:fixed!important;z-index:2147483647!important;display:none;left:0;top:0;opacity:1!important;transform:none!important;filter:none!important;pointer-events:auto!important;visibility:visible!important";
        var sh = host.attachShadow({ mode: "closed" });
        chip = document.createElement("button");
        chip.type = "button";
        chip.style.cssText = "all:initial;font:600 13px system-ui,Segoe UI,sans-serif;background:#111;color:#fff;border-radius:999px;padding:7px 14px;cursor:pointer;box-shadow:0 4px 14px rgba(0,0,0,.3)";
        chip.textContent = "Autofill address";
        chip.addEventListener("mousedown", function (ev) { ev.preventDefault(); });
        chip.addEventListener("click", function (ev) { if (chipSafe(host, ev) && chipFor) fillAddress(chipFor); hideChip(); });
        sh.appendChild(chip);
        (document.body || document.documentElement).appendChild(host);
      }
      var r = el.getBoundingClientRect();
      host.style.left = Math.max(4, Math.min(r.left, innerWidth - 170)) + "px";
      host.style.top = Math.min(innerHeight - 40, r.bottom + 4) + "px";
      host.style.display = "block";
    };
    var fillAddress = function (from) {
      var scope = from.form || document;
      var map = {
        "given-name": addr.first, "family-name": addr.last, name: ((addr.first || "") + " " + (addr.last || "")).trim(),
        email: addr.email, tel: addr.phone, organization: addr.org, "address-line1": addr.street, "address-line2": addr.street2,
        "address-level2": addr.city, "address-level1": addr.state, "postal-code": addr.zip, country: addr.country
      };
      Array.prototype.forEach.call(scope.querySelectorAll("input,select"), function (el) {
        if (!visible(el)) return;
        var t = tokenOf(el), v = map[t];
        if (!v || el.value) return;
        if (el.tagName === "SELECT") {
          var lv = String(v).toLowerCase();
          for (var i = 0; i < el.options.length; i++) {
            var o = el.options[i];
            if (o.value.toLowerCase() === lv || o.text.toLowerCase() === lv) { setVal(el, o.value); break; }
          }
        } else setVal(el, v);
      });
    };
    ipc.on("addr-data", function (_e, d) { addr = d || null; addrAsked = true; var a = document.activeElement; if (addr && a && tokenOf(a)) { chipFor = a; showChip(a); } });
    document.addEventListener("focusin", function (e) {
      var el = e.target;
      if (!el || el.tagName !== "INPUT" || !tokenOf(el) || el.value) { hideChip(); return; }
      chipFor = el;
      if (location.protocol !== "https:") return;
      if (!addrAsked) ipc.sendToHost("addr-request", {});
      else showChip(el);
    });
    document.addEventListener("focusout", function () { setTimeout(function () { if (!(document.activeElement && tokenOf(document.activeElement))) hideChip(); }, 150); });
    window.addEventListener("scroll", hideChip, true);
  }
} catch (e) {}
