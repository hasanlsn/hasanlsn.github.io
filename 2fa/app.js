/* 2FA Lab — TOTP/HOTP calculations run entirely in the browser. */
(function () {
  "use strict";

  var B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  var STORE_KEY = "hsnlsn-otp-lab-configs-v1";
  var MAX_VECTORS = 1000;
  var LANG = (document.documentElement.lang || "en").toLowerCase().indexOf("tr") === 0 ? "tr" : "en";

  var STRINGS = {
    en: {
      secretError: "Secret must be Base32: letters A–Z and digits 2–7.",
      digitsError: "Enter a {digits}-digit numeric code.",
      verifyValid: "Valid at counter {counter} (no drift).",
      verifyValidDrift: "Valid at counter {counter} (drift {delta} step).",
      verifyValidDriftPlural: "Valid at counter {counter} (drift {delta} steps).",
      verifyInvalid: "No match in ±{window} step. Check secret, digits, period and clock.",
      verifyInvalidPlural: "No match in ±{window} steps. Check secret, digits, period and clock.",
      fixtureRange: "End must be greater than or equal to start.",
      fixtureTooMany: "Too many vectors — narrow the range or raise the step (max {max}).",
      promptName: "Name this test configuration:",
      confirmClear: "Delete all saved test configurations from this browser?",
      storageError: "Local storage is unavailable in this browser mode.",
      importBadUri: "That does not look like a valid URI.",
      importBadScheme: "Only otpauth:// URIs are supported.",
      importBadType: "Only TOTP and HOTP are supported.",
      importLoaded: "Loaded {type} configuration.",
      copied: "Copied",
      load: "Load",
      delete: "Delete",
      secondShort: "s",
      accountFallback: "account",
      testFallback: "Test"
    },
    tr: {
      secretError: "Gizli anahtar Base32 olmalı: A–Z harfleri ve 2–7 rakamları.",
      digitsError: "{digits} haneli sayısal bir kod girin.",
      verifyValid: "Geçerli — sayaç {counter} (kayma yok).",
      verifyValidDrift: "Geçerli — sayaç {counter} (kayma {delta} adım).",
      verifyValidDriftPlural: "Geçerli — sayaç {counter} (kayma {delta} adım).",
      verifyInvalid: "±{window} adım içinde eşleşme yok. Gizli anahtarı, hane sayısını, süreyi ve saati kontrol edin.",
      verifyInvalidPlural: "±{window} adım içinde eşleşme yok. Gizli anahtarı, hane sayısını, süreyi ve saati kontrol edin.",
      fixtureRange: "Bitiş, başlangıca eşit veya ondan büyük olmalı.",
      fixtureTooMany: "Çok fazla vektör — aralığı daraltın veya adımı büyütün (en fazla {max}).",
      promptName: "Bu test yapılandırmasına bir ad verin:",
      confirmClear: "Bu tarayıcıdaki tüm kayıtlı test yapılandırmaları silinsin mi?",
      storageError: "Bu tarayıcı modunda yerel depolama kullanılamıyor.",
      importBadUri: "Bu geçerli bir URI gibi görünmüyor.",
      importBadScheme: "Yalnızca otpauth:// adresleri desteklenir.",
      importBadType: "Yalnızca TOTP ve HOTP desteklenir.",
      importLoaded: "{type} yapılandırması yüklendi.",
      copied: "Kopyalandı",
      load: "Yükle",
      delete: "Sil",
      secondShort: "sn",
      accountFallback: "hesap",
      testFallback: "Test"
    }
  };

  function t(key, vars) {
    var table = STRINGS[LANG] || STRINGS.en;
    var text = table[key] || STRINGS.en[key] || key;
    if (vars) {
      Object.keys(vars).forEach(function (name) {
        text = text.split("{" + name + "}").join(String(vars[name]));
      });
    }
    return text;
  }

  function $(id) { return document.getElementById(id); }

  var els = {
    secret: $("secret"), issuer: $("issuer"), account: $("account"),
    digits: $("digits"), period: $("period"), algorithm: $("algorithm"),
    error: $("config-error"), algoPill: $("algo-pill"),
    totpCode: $("totp-code"), totpBar: $("totp-bar"), totpProgress: $("totp-progress"),
    remaining: $("totp-remaining"), counterOut: $("totp-counter"), stepOut: $("totp-step"),
    uri: $("uri"), uriType: $("uri-type"), uriCounter: $("uri-counter"),
    qr: $("qr"), qrCaption: $("qr-caption"),
    hotpCounter: $("hotp-counter"), hotpCode: $("hotp-code"),
    offset: $("offset"), offsetCode: $("offset-code"), driftBody: $("drift-body"),
    verifyMode: $("verify-mode"), window: $("window"), verifyCode: $("verify-code"),
    verifyResult: $("verify-result"),
    fixStart: $("fix-start"), fixEnd: $("fix-end"), fixStep: $("fix-step"),
    fixOutput: $("fix-output"),
    savedSection: $("saved-section"), savedList: $("saved-list")
  };

  var ui = {
    totpSeq: 0,
    lastQrUri: "",
    qrTimer: null,
    tickTimer: null,
    vectorJson: ""
  };

  /* ---------- Encoding helpers ---------- */

  function normalizeSecret(raw) {
    return String(raw || "").toUpperCase().replace(/[\s\-]/g, "").replace(/=+$/, "");
  }

  function base32Decode(raw) {
    var s = normalizeSecret(raw);
    if (!s.length) throw new Error("empty");
    if (!/^[A-Z2-7]+$/.test(s)) throw new Error("charset");
    var out = [];
    var buffer = 0;
    var bits = 0;
    for (var i = 0; i < s.length; i++) {
      buffer = ((buffer << 5) | B32.indexOf(s.charAt(i))) & 0xffff;
      bits += 5;
      if (bits >= 8) {
        out.push((buffer >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    if (!out.length) throw new Error("short");
    return new Uint8Array(out);
  }

  function base32Encode(bytes) {
    var out = "";
    var buffer = 0;
    var bits = 0;
    for (var i = 0; i < bytes.length; i++) {
      buffer = (buffer << 8) | bytes[i];
      bits += 8;
      while (bits >= 5) {
        out += B32.charAt((buffer >>> (bits - 5)) & 31);
        bits -= 5;
      }
    }
    if (bits > 0) out += B32.charAt((buffer << (5 - bits)) & 31);
    return out;
  }

  function counterBytes(counter) {
    var bytes = new Uint8Array(8);
    var v = BigInt(counter);
    for (var i = 7; i >= 0; i--) {
      bytes[i] = Number(v & 255n);
      v >>= 8n;
    }
    return bytes;
  }

  /* ---------- OTP core ---------- */

  async function hmac(keyBytes, message, algorithm) {
    var key = await crypto.subtle.importKey(
      "raw", keyBytes, { name: "HMAC", hash: algorithm }, false, ["sign"]
    );
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
  }

  async function hotp(keyBytes, counter, digits, algorithm) {
    var mac = await hmac(keyBytes, counterBytes(counter), algorithm);
    var offset = mac[mac.length - 1] & 0x0f;
    var binary =
      ((mac[offset] & 0x7f) << 24) |
      ((mac[offset + 1] & 0xff) << 16) |
      ((mac[offset + 2] & 0xff) << 8) |
      (mac[offset + 3] & 0xff);
    var code = String(binary % Math.pow(10, digits));
    while (code.length < digits) code = "0" + code;
    return code;
  }

  function totpCounter(period, offsetSeconds) {
    return Math.floor((Date.now() / 1000 + (offsetSeconds || 0)) / period);
  }

  async function totp(keyBytes, period, digits, algorithm, offsetSeconds) {
    var counter = totpCounter(period, offsetSeconds);
    return { counter: counter, code: await hotp(keyBytes, counter, digits, algorithm) };
  }

  function formatCode(code) {
    if (!code) return "------";
    if (code.length === 6) return code.slice(0, 3) + " " + code.slice(3);
    if (code.length === 8) return code.slice(0, 4) + " " + code.slice(4);
    return code;
  }

  /* ---------- Configuration ---------- */

  function readConfig() {
    return {
      secret: normalizeSecret(els.secret.value),
      issuer: els.issuer.value.trim(),
      account: els.account.value.trim(),
      digits: parseInt(els.digits.value, 10) || 6,
      period: parseInt(els.period.value, 10) || 30,
      algorithm: els.algorithm.value,
      counter: Math.max(0, parseInt(els.hotpCounter.value, 10) || 0)
    };
  }

  function buildUri(cfg, type) {
    var label = cfg.issuer
      ? encodeURIComponent(cfg.issuer) + ":" + encodeURIComponent(cfg.account)
      : encodeURIComponent(cfg.account || "account");
    var params = ["secret=" + encodeURIComponent(cfg.secret)];
    if (cfg.issuer) params.push("issuer=" + encodeURIComponent(cfg.issuer));
    params.push("algorithm=" + cfg.algorithm.replace("-", ""));
    params.push("digits=" + cfg.digits);
    params.push(type === "hotp" ? "counter=" + cfg.counter : "period=" + cfg.period);
    return "otpauth://" + type + "/" + label + "?" + params.join("&");
  }

  function showError(message) {
    if (!els.error) return;
    if (message) {
      els.error.textContent = message;
      els.error.hidden = false;
    } else {
      els.error.hidden = true;
      els.error.textContent = "";
    }
  }

  function applyConfig() {
    var cfg = readConfig();
    var bytes;

    try {
      bytes = base32Decode(cfg.secret);
      showError("");
    } catch (error) {
      showError(t("secretError"));
      clearCodes();
      return;
    }

    els.algoPill.textContent = cfg.algorithm + " · " + cfg.digits + " · " + cfg.period + t("secondShort");

    updateUri();

    tick();
    generateHotp();
  }

  function updateUri() {
    var cfg = readConfig();
    var type = els.uriType && els.uriType.value === "hotp" ? "hotp" : "totp";
    var uri = buildUri(cfg, type);
    els.uri.value = uri;
    els.qrCaption.textContent = uri.length > 96 ? uri.slice(0, 96) + "…" : uri;
    if (els.uriCounter) els.uriCounter.disabled = type !== "hotp";
    clearTimeout(ui.qrTimer);
    ui.qrTimer = setTimeout(function () { drawQr(uri); }, 120);
  }

  function syncCounter(value) {
    var counter = Math.max(0, parseInt(value, 10) || 0);
    els.hotpCounter.value = String(counter);
    if (els.uriCounter) els.uriCounter.value = String(counter);
  }

  function clearCodes() {
    els.totpCode.textContent = "------";
    els.hotpCode.textContent = "------";
    els.uri.value = "";
    els.qrCaption.textContent = "";
    ui.lastQrUri = "";
    var ctx = els.qr.getContext("2d");
    ctx.clearRect(0, 0, els.qr.width, els.qr.height);
  }

  /* ---------- Live TOTP ---------- */

  async function tick() {
    var cfg = readConfig();
    var bytes;
    try {
      bytes = base32Decode(cfg.secret);
    } catch (error) {
      return;
    }

    var seq = ++ui.totpSeq;
    var nowSec = Date.now() / 1000;
    var counter = Math.floor(nowSec / cfg.period);
    var remaining = cfg.period - (nowSec % cfg.period);
    var ratio = Math.max(0, Math.min(1, remaining / cfg.period));

    els.totpBar.style.transform = "scaleX(" + ratio.toFixed(4) + ")";
    els.totpProgress.setAttribute("aria-valuenow", String(Math.round(ratio * 100)));
    els.remaining.textContent = Math.ceil(remaining) + "s";
    els.counterOut.textContent = String(counter);
    els.stepOut.textContent = new Date(counter * cfg.period * 1000).toISOString().slice(11, 19) + " UTC";

    var code;
    try {
      code = await hotp(bytes, counter, cfg.digits, cfg.algorithm);
    } catch (error) {
      return;
    }
    if (seq !== ui.totpSeq) return;
    els.totpCode.textContent = formatCode(code);
    els.totpCode.dataset.raw = code;

    if (els.offsetCode && parseInt(els.offset.value, 10)) {
      updateOffsetCode();
    }
  }

  async function updateOffsetCode() {
    var cfg = readConfig();
    var offset = parseInt(els.offset.value, 10) || 0;
    try {
      var bytes = base32Decode(cfg.secret);
      var result = await totp(bytes, cfg.period, cfg.digits, cfg.algorithm, offset);
      els.offsetCode.value = formatCode(result.code);
    } catch (error) {
      els.offsetCode.value = "------";
    }
  }

  /* ---------- HOTP ---------- */

  async function generateHotp() {
    var cfg = readConfig();
    try {
      var bytes = base32Decode(cfg.secret);
      var code = await hotp(bytes, cfg.counter, cfg.digits, cfg.algorithm);
      els.hotpCode.textContent = formatCode(code);
      els.hotpCode.dataset.raw = code;
    } catch (error) {
      els.hotpCode.textContent = "------";
      els.hotpCode.dataset.raw = "";
    }
  }

  /* ---------- QR ---------- */

  function drawQr(text) {
    if (typeof qrcode !== "function" || !text) return;
    if (text === ui.lastQrUri) return;

    var canvas = els.qr;
    var ctx = canvas.getContext("2d");
    var qr;
    try {
      qrcode.stringToBytes = qrcode.stringToBytesFuncs["UTF-8"];
      qr = qrcode(0, "M");
      qr.addData(text, "Byte");
      qr.make();
    } catch (error) {
      return;
    }

    var count = qr.getModuleCount();
    var margin = 4;
    var scale = Math.max(3, Math.floor(320 / (count + margin * 2)));
    var size = (count + margin * 2) * scale;

    canvas.width = size;
    canvas.height = size;
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = "#000000";

    for (var row = 0; row < count; row++) {
      for (var col = 0; col < count; col++) {
        if (qr.isDark(row, col)) {
          ctx.fillRect((col + margin) * scale, (row + margin) * scale, scale, scale);
        }
      }
    }

    ui.lastQrUri = text;
  }

  /* ---------- Drift ---------- */

  async function runDrift() {
    var cfg = readConfig();
    var bytes;
    try {
      bytes = base32Decode(cfg.secret);
    } catch (error) {
      return;
    }

    var offsets = [-90, -60, -30, 0, 30, 60, 90];
    var rows = [];
    for (var i = 0; i < offsets.length; i++) {
      var result = await totp(bytes, cfg.period, cfg.digits, cfg.algorithm, offsets[i]);
      rows.push({ offset: offsets[i], code: result.code, counter: result.counter });
    }

    els.driftBody.textContent = "";
    rows.forEach(function (row) {
      var tr = document.createElement("tr");
      var tdOffset = document.createElement("td");
      var tdCode = document.createElement("td");
      var tdCounter = document.createElement("td");
      tdOffset.textContent = (row.offset > 0 ? "+" : "") + row.offset + "s";
      tdCode.textContent = formatCode(row.code);
      if (row.offset === 0) tdCode.style.fontWeight = "700";
      tdCounter.textContent = String(row.counter);
      tr.appendChild(tdOffset);
      tr.appendChild(tdCode);
      tr.appendChild(tdCounter);
      els.driftBody.appendChild(tr);
    });
  }

  /* ---------- Verification ---------- */

  async function verifyCode() {
    var cfg = readConfig();
    var code = els.verifyCode.value.replace(/\s/g, "");
    var windowSteps = Math.max(0, Math.min(10, parseInt(els.window.value, 10) || 0));
    var mode = els.verifyMode.value;
    var bytes;

    els.verifyResult.className = "result";

    if (!new RegExp("^\\d{" + cfg.digits + "}$").test(code)) {
      els.verifyResult.classList.add("bad");
      els.verifyResult.textContent = t("digitsError", { digits: cfg.digits });
      return;
    }

    try {
      bytes = base32Decode(cfg.secret);
    } catch (error) {
      els.verifyResult.classList.add("bad");
      els.verifyResult.textContent = t("secretError");
      return;
    }

    var base = mode === "totp"
      ? totpCounter(cfg.period)
      : Math.max(0, parseInt(els.hotpCounter.value, 10) || 0);

    for (var delta = -windowSteps; delta <= windowSteps; delta++) {
      var counter = base + delta;
      if (counter < 0) continue;
      var candidate = await hotp(bytes, counter, cfg.digits, cfg.algorithm);
      if (candidate === code) {
        var deltaText = (delta > 0 ? "+" : "") + delta;
        els.verifyResult.classList.add("ok");
        if (delta === 0) {
          els.verifyResult.textContent = t("verifyValid", { counter: counter });
        } else {
          els.verifyResult.textContent = t(
            Math.abs(delta) === 1 ? "verifyValidDrift" : "verifyValidDriftPlural",
            { counter: counter, delta: deltaText }
          );
        }
        return;
      }
    }

    els.verifyResult.classList.add("bad");
    els.verifyResult.textContent = t(
      windowSteps === 1 ? "verifyInvalid" : "verifyInvalidPlural",
      { window: windowSteps }
    );
  }

  /* ---------- Fixtures ---------- */

  async function generateVectors() {
    var cfg = readConfig();
    var start = parseInt(els.fixStart.value, 10);
    var end = parseInt(els.fixEnd.value, 10);
    var step = Math.max(1, parseInt(els.fixStep.value, 10) || cfg.period);
    var bytes;

    if (!isFinite(start) || !isFinite(end) || end < start) {
      els.fixOutput.value = t("fixtureRange");
      return;
    }
    if ((end - start) / step + 1 > MAX_VECTORS) {
      els.fixOutput.value = t("fixtureTooMany", { max: MAX_VECTORS });
      return;
    }

    try {
      bytes = base32Decode(cfg.secret);
    } catch (error) {
      els.fixOutput.value = t("secretError");
      return;
    }

    var vectors = [];
    for (var t = start; t <= end; t += step) {
      var counter = Math.floor(t / cfg.period);
      var code = await hotp(bytes, counter, cfg.digits, cfg.algorithm);
      vectors.push({
        unix: t,
        iso: new Date(t * 1000).toISOString(),
        counter: counter,
        code: code
      });
    }

    ui.vectorJson = JSON.stringify({
      generatedAt: new Date().toISOString(),
      secret: cfg.secret,
      algorithm: cfg.algorithm,
      digits: cfg.digits,
      period: cfg.period,
      vectors: vectors
    }, null, 2);

    els.fixOutput.value = ui.vectorJson;
  }

  /* ---------- Saved configurations ---------- */

  function readStore() {
    try {
      var raw = localStorage.getItem(STORE_KEY);
      var list = raw ? JSON.parse(raw) : [];
      return Array.isArray(list) ? list : [];
    } catch (error) {
      return [];
    }
  }

  function writeStore(list) {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify(list));
      return true;
    } catch (error) {
      return false;
    }
  }

  function renderSaved() {
    var list = readStore();
    els.savedList.textContent = "";
    els.savedSection.hidden = list.length === 0;

    list.forEach(function (item, index) {
      var li = document.createElement("li");

      var name = document.createElement("span");
      name.className = "saved-name";
      name.textContent = item.name;

      var meta = document.createElement("span");
      meta.className = "saved-meta";
      meta.textContent = item.algorithm + " · " + item.digits + " · " + item.period + t("secondShort");

      var load = document.createElement("button");
      load.type = "button";
      load.className = "btn btn-ghost btn-sm";
      load.textContent = t("load");
      load.addEventListener("click", function () { loadConfig(item); });

      var del = document.createElement("button");
      del.type = "button";
      del.className = "btn btn-ghost btn-sm";
      del.textContent = t("delete");
      del.addEventListener("click", function () {
        var next = readStore().filter(function (_, i) { return i !== index; });
        writeStore(next);
        renderSaved();
      });

      li.appendChild(name);
      li.appendChild(meta);
      li.appendChild(load);
      li.appendChild(del);
      els.savedList.appendChild(li);
    });
  }

  function loadConfig(item) {
    els.secret.value = item.secret;
    els.issuer.value = item.issuer;
    els.account.value = item.account;
    els.digits.value = String(item.digits);
    els.period.value = String(item.period);
    els.algorithm.value = item.algorithm;
    els.hotpCounter.value = String(item.counter || 0);
    if (els.uriCounter) els.uriCounter.value = String(item.counter || 0);
    applyConfig();
  }

  function saveConfig() {
    var cfg = readConfig();
    try {
      base32Decode(cfg.secret);
    } catch (error) {
      showError(t("secretError"));
      return;
    }

    var fallback = (cfg.issuer || t("testFallback")) + " · " + (cfg.account || t("accountFallback"));
    var name = window.prompt(t("promptName"), fallback);
    if (!name) return;

    var list = readStore();
    list.push({
      name: name.slice(0, 60),
      secret: cfg.secret,
      issuer: cfg.issuer,
      account: cfg.account,
      digits: cfg.digits,
      period: cfg.period,
      algorithm: cfg.algorithm,
      counter: cfg.counter,
      savedAt: new Date().toISOString()
    });
    if (!writeStore(list)) {
      showError(t("storageError"));
      return;
    }
    renderSaved();
  }

  /* ---------- Import ---------- */

  function importUri() {
    var raw = $("import-uri").value.trim();
    var hint = $("import-hint");
    if (!raw) return;

    var url;
    try {
      url = new URL(raw);
    } catch (error) {
      hint.textContent = t("importBadUri");
      return;
    }

    if (url.protocol !== "otpauth:") {
      hint.textContent = t("importBadScheme");
      return;
    }

    var type = url.hostname.toLowerCase();
    if (type !== "totp" && type !== "hotp") {
      hint.textContent = t("importBadType");
      return;
    }

    var label = decodeURIComponent(url.pathname.replace(/^\//, ""));
    var sep = label.indexOf(":");
    var params = url.searchParams;
    var secret = params.get("secret") || "";
    var issuer = params.get("issuer") || (sep > 0 ? label.slice(0, sep) : "");
    var account = sep > 0 ? label.slice(sep + 1) : label;

    els.secret.value = secret;
    els.issuer.value = issuer;
    els.account.value = account;
    els.algorithm.value = (params.get("algorithm") || "SHA1").toUpperCase().replace(/^SHA-?/, "SHA-");
    els.digits.value = params.get("digits") === "8" ? "8" : "6";
    els.period.value = params.get("period") === "60" ? "60" : "30";
    if (els.uriType) els.uriType.value = type;
    if (type === "hotp" && params.get("counter")) {
      els.hotpCounter.value = params.get("counter");
    }
    if (els.uriCounter) els.uriCounter.value = els.hotpCounter.value;

    hint.textContent = t("importLoaded", { type: type.toUpperCase() });
    applyConfig();
  }

  /* ---------- Clipboard & downloads ---------- */

  function copyText(text, button) {
    function done() {
      if (!button) return;
      if (!button.dataset.label) button.dataset.label = button.textContent;
      button.textContent = t("copied");
      clearTimeout(button._copyTimer);
      button._copyTimer = setTimeout(function () {
        button.textContent = button.dataset.label;
      }, 1400);
    }

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done).catch(function () { fallbackCopy(text); done(); });
      return;
    }
    fallbackCopy(text);
    done();
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try { document.execCommand("copy"); } catch (error) { /* ignore */ }
    document.body.removeChild(area);
  }

  function downloadBlob(content, filename, type) {
    var blob = new Blob([content], { type: type });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function downloadQr() {
    if (!ui.lastQrUri) return;
    els.qr.toBlob(function (blob) {
      if (!blob) return;
      var url = URL.createObjectURL(blob);
      var link = document.createElement("a");
      link.href = url;
      link.download = "otpauth-qr.png";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    }, "image/png");
  }

  /* ---------- Init ---------- */

  function randomize() {
    var bytes = new Uint8Array(20);
    crypto.getRandomValues(bytes);
    els.secret.value = base32Encode(bytes);
    els.account.value = "test-" + Math.random().toString(36).slice(2, 7) + "@example.com";
    applyConfig();
  }

  function init() {
    if (!window.crypto || !window.crypto.subtle) {
      showError("This browser does not expose the Web Crypto API. Open the page over HTTPS in a modern browser.");
      return;
    }

    var now = Math.floor(Date.now() / 1000);
    els.fixStart.value = String(now - 60);
    els.fixEnd.value = String(now + 540);
    els.fixStep.value = "30";
    els.offsetCode.value = "------";

    ["secret", "issuer", "account"].forEach(function (key) {
      els[key].addEventListener("input", applyConfig);
    });
    ["digits", "period", "algorithm"].forEach(function (key) {
      els[key].addEventListener("change", applyConfig);
    });

    els.hotpCounter.addEventListener("input", function () {
      if (els.uriCounter) els.uriCounter.value = els.hotpCounter.value || "0";
      generateHotp();
      updateUri();
    });
    if (els.uriCounter) {
      els.uriCounter.addEventListener("input", function () {
        els.hotpCounter.value = els.uriCounter.value || "0";
        generateHotp();
        updateUri();
      });
    }
    if (els.uriType) {
      els.uriType.addEventListener("change", function () {
        if (els.uriType.value === "hotp") syncCounter(els.uriCounter.value);
        updateUri();
        generateHotp();
      });
    }
    els.offset.addEventListener("change", updateOffsetCode);

    $("randomize").addEventListener("click", randomize);
    $("save-config").addEventListener("click", saveConfig);
    $("clear-configs").addEventListener("click", function () {
      if (window.confirm(t("confirmClear"))) {
        writeStore([]);
        renderSaved();
      }
    });

    $("copy-secret").addEventListener("click", function (event) {
      copyText(readConfig().secret, event.currentTarget);
    });
    $("copy-code").addEventListener("click", function (event) {
      copyText(els.totpCode.dataset.raw || "", event.currentTarget);
    });
    $("copy-hotp").addEventListener("click", function (event) {
      copyText(els.hotpCode.dataset.raw || "", event.currentTarget);
    });
    $("copy-uri").addEventListener("click", function (event) {
      copyText(els.uri.value, event.currentTarget);
    });

    $("download-qr").addEventListener("click", downloadQr);
    $("import-btn").addEventListener("click", importUri);

    $("hotp-generate").addEventListener("click", generateHotp);
    $("hotp-next").addEventListener("click", function () {
      els.hotpCounter.value = String((parseInt(els.hotpCounter.value, 10) || 0) + 1);
      generateHotp();
    });

    $("drift-run").addEventListener("click", runDrift);
    $("verify-btn").addEventListener("click", verifyCode);
    els.verifyCode.addEventListener("keydown", function (event) {
      if (event.key === "Enter") verifyCode();
    });

    $("fix-generate").addEventListener("click", generateVectors);
    $("fix-copy").addEventListener("click", function (event) {
      var button = event.currentTarget;
      if (!ui.vectorJson) generateVectors().then(function () { copyText(ui.vectorJson, button); });
      else copyText(ui.vectorJson, button);
    });
    $("fix-download").addEventListener("click", function () {
      if (!ui.vectorJson) return generateVectors();
      downloadBlob(ui.vectorJson, "totp-vectors.json", "application/json");
    });

    applyConfig();
    renderSaved();

    ui.tickTimer = setInterval(tick, 250);
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) tick();
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
