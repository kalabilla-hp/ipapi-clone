/*
 * botdetect.js - passive browser automation detector.
 *
 * Implements the signal groups documented by Nikolai Tschacher on
 * incolumitas.com ("The Machine Behind the Browser", Nov 2026; "botstop.io",
 * Aug 2026; "Browser Red Pills", Jan 2021; "On High-Precision JavaScript
 * Timers", Dec 2021) and used by ipapi.is for signup protection and the
 * geolocation study's "Human" cleaning step.
 *
 * Signal groups:
 *   CDP   - Chrome DevTools Protocol side effects (Runtime.enable, Network.enable)
 *   PW    - Puppeteer / Playwright launch-switch and emulation leaks
 *   HEAD  - headless / shell signals
 *   HW    - timing side channels that measure the hardware under the browser
 *           (baseline vs differential operations, as in the "red pills" post)
 *
 * No signal is a hard proof on its own; the verdict is a score.
 */
(function (global) {
  'use strict';

  function now() {
    return performance.now();
  }

  // -------------------------------------------------------------------------
  // CDP: Runtime.enable side effects
  // -------------------------------------------------------------------------
  // When Runtime.enable is active, console.debug(error) inspects the error
  // object in the console preview, which invokes a custom message getter.
  // C2 in the blog's table.
  function cdpConsoleGetterProbe() {
    var hit = false;
    var err = new Error('probe');
    try {
      Object.defineProperty(err, 'message', {
        get: function () { hit = true; return 'probe'; },
        configurable: true,
      });
    } catch (e) { /* ignore */ }
    try { console.debug(err); } catch (e) { /* ignore */ }
    return hit;
  }

  // C1: a compiled-out CDP client string probe: functions defined by an
  // injected CDP client (e.g. via console.debug of a string) leave a marker in
  // the error stack. We approximate it by checking whether a stack captured
  // inside a console.debug getter contains CDP-injected frames.
  function cdpStackProbe() {
    var frames = [];
    var oldPrepare = Error.prepareStackTrace;
    try {
      Error.prepareStackTrace = function (e, stack) { return stack; };
      var obj = {};
      Object.defineProperty(obj, 'stack', {
        get: function () {
          var e = new Error();
          var s = e.stack;
          if (Array.isArray(s)) frames = s.map(function (f) { return String(f.getFileName ? f.getFileName() : ''); });
          return '';
        },
      });
      try { console.debug(obj); } catch (e) { /* ignore */ }
    } catch (e) { /* ignore */ }
    Error.prepareStackTrace = oldPrepare;
    return frames.some(function (f) { return f.indexOf('pptr:') === 0 || f.indexOf('__playwright') >= 0; });
  }

  // C3: Network.enable arrives before the frame's load. A CDP client that
  // enables Network before navigation makes the very first resource timing
  // entry start at ~0 and the document request visible; we check for the
  // Playwright/Puppeteer init-script globals that come with it.
  function cdpInitScriptProbe() {
    return typeof window.__playwright__binding__ !== 'undefined' ||
           typeof window.__pwInitScripts !== 'undefined' ||
           typeof window.__puppeteer_evaluation_script__ !== 'undefined';
  }

  // -------------------------------------------------------------------------
  // Puppeteer / Playwright / headless signals
  // -------------------------------------------------------------------------
  function automationSignals() {
    var out = {};
    out.webdriver = navigator.webdriver === true;
    out.cdp_console_getter = cdpConsoleGetterProbe();
    out.cdp_stack = cdpStackProbe();
    out.cdp_init_script = cdpInitScriptProbe();

    // H2: headless platform has no input devices
    try {
      out.no_hover_pointer = matchMedia('(hover: none)').matches;
      out.no_fine_pointer = matchMedia('(pointer: none)').matches;
    } catch (e) { /* ignore */ }

    // H3: no GPU / software renderer
    try {
      var c = document.createElement('canvas');
      var gl = c.getContext('webgl') || c.getContext('experimental-webgl');
      if (gl) {
        var dbg = gl.getExtension('WEBGL_debug_renderer_info');
        out.webgl_renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
        out.webgl_vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
      }
      out.software_gl = /swiftshader|llvmpipe|mesa|software/i.test(String(out.webgl_renderer || ''));
    } catch (e) { /* ignore */ }

    // S1: the headless shell does not expose Chrome's own runtime object
    out.no_chrome_object = typeof window.chrome === 'undefined' ||
                           typeof window.chrome.runtime === 'undefined' && !/Chrome\//.test(navigator.userAgent) === false;

    // F4: User-Agent Client Hints vs User-Agent string mismatch (setUserAgent over CDP)
    try {
      if (navigator.userAgentData && navigator.userAgentData.brands) {
        var brands = navigator.userAgentData.brands.map(function (b) { return b.brand; }).join(',');
        out.ua_ch_brands = brands;
        var ua = navigator.userAgent;
        if (brands && /Chrome\//.test(ua) && !/Chromium|Google Chrome|HeadlessChrome/.test(brands)) {
          out.ua_ch_mismatch = true;
        }
      }
    } catch (e) { /* ignore */ }

    // S2: SVG systemLanguage vs navigator.languages (headless has no accept-language)
    try {
      var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.innerHTML = '<text systemLanguage="en"><tspan>en</tspan></text>';
      out.svg_system_language_ok = !!svg.querySelector('tspan');
    } catch (e) { /* ignore */ }

    // S4: performance.memory.jsHeapSizeLimit (headless without site isolation)
    try {
      if (performance.memory) {
        out.js_heap_limit = performance.memory.jsHeapSizeLimit;
        // normal Chrome exposes a non-round limit; headless/shell leaks exact powers
        out.suspicious_heap_limit = performance.memory.jsHeapSizeLimit === 4294705152 ||
                                    performance.memory.jsHeapSizeLimit === 2147483648;
      }
    } catch (e) { /* ignore */ }

    // F3: OptimizationHints feature (disabled by Puppeteer launch switches)
    try {
      out.language_detector_api = typeof global.LanguageDetector !== 'undefined';
    } catch (e) { /* ignore */ }

    // Plugins / media devices (older scraping-service fingerprints)
    out.plugins = navigator.plugins ? navigator.plugins.length : 0;
    out.languages = navigator.languages ? Array.from(navigator.languages) : [];
    out.platform = navigator.platform;
    out.hardware_concurrency = navigator.hardwareConcurrency || 0;
    out.device_memory = navigator.deviceMemory || 0;
    out.screen = screen.width + 'x' + screen.height + '@' + (window.devicePixelRatio || 1);
    out.timezone = (function () {
      try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { return ''; }
    })();
    out.touch_points = navigator.maxTouchPoints || 0;

    // F1: history-state flooding timing (Puppeteer disables IPC flooding protection)
    try {
      var t0 = now();
      for (var i = 0; i < 200; i++) {
        try { history.replaceState(history.state, '', '#p' + i); } catch (e) { break; }
      }
      out.history_flood_ms = now() - t0;
    } catch (e) { /* ignore */ }
    return out;
  }

  // -------------------------------------------------------------------------
  // Hardware / timing side channels ("red pills")
  // -------------------------------------------------------------------------
  function baselineOperation() {
    var arr = [];
    var random = Math.floor(Math.random() * 1000000);
    for (var i = 0; i < 40000; i++) arr.push(random + i);
    var s = 0;
    for (var j = 0; j < 40000; j++) s += arr.pop();
    return s;
  }

  function differentialOperation() {
    // GPU/canvas bound work: cloud VMs and serverless containers have weak or
    // no GPU, so this takes disproportionately longer there.
    var c = document.createElement('canvas');
    c.width = 512; c.height = 512;
    var ctx = c.getContext('2d');
    if (!ctx) return 0;
    for (var i = 0; i < 60; i++) {
      ctx.fillStyle = 'rgb(' + (i * 4 % 255) + ',100,200)';
      ctx.fillRect(0, 0, 512, 512);
      ctx.rotate(0.02);
      ctx.fillText('redpill', 10 + i, 200);
    }
    return c.toDataURL().length;
  }

  function timingProbes() {
    var out = {};
    // performance.now() granularity
    var vals = [];
    var last = now();
    var steps = 0;
    var tEnd = now() + 50;
    while (now() < tEnd && steps < 200000) {
      var v = now();
      if (v !== last) { vals.push(v - last); last = v; steps++; }
    }
    vals.sort(function (a, b) { return a - b; });
    out.timer_granularity_ms = vals.length ? vals[Math.floor(vals.length / 2)] : null;

    // baseline vs differential ratio (red pill)
    var b0 = now(); baselineOperation(); var bt = Math.max(now() - b0, 0.001);
    var d0 = now(); differentialOperation(); var dt = now() - d0;
    out.baseline_ms = Math.round(bt * 100) / 100;
    out.differential_ms = Math.round(dt * 100) / 100;
    out.redpill_ratio = Math.round((dt / bt) * 100) / 100;

    // WebGL float render benchmark
    try {
      var c = document.createElement('canvas');
      var gl = c.getContext('webgl');
      if (gl) {
        var t1 = now();
        var pixels = new Uint8Array(256 * 256 * 4);
        for (var i = 0; i < 20; i++) gl.readPixels(0, 0, 256, 256, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
        out.readpixels_ms = Math.round((now() - t1) * 100) / 100;
      }
    } catch (e) { /* ignore */ }
    return out;
  }

  // -------------------------------------------------------------------------
  // Behavioral signals (incolumitas: "Behavioral Analysis for Bot Detection",
  // "Recording Mouse Movements and other User Interactions with JavaScript")
  // -------------------------------------------------------------------------
  function startBehaviorCollector() {
    var b = { moves: 0, clicks: 0, keys: 0, lastT: 0, intervals: [], points: [], started: now() };
    function onMove(e) {
      var t = now();
      if (b.lastT) b.intervals.push(t - b.lastT);
      b.lastT = t;
      b.moves++;
      if (b.points.length < 64) b.points.push([e.clientX, e.clientY, Math.round(t)]);
    }
    function onClick() { b.clicks++; }
    function onKey() { b.keys++; }
    if (typeof window !== 'undefined' && window.addEventListener) {
      window.addEventListener('mousemove', onMove, { passive: true });
      window.addEventListener('click', onClick, { passive: true });
      window.addEventListener('keydown', onKey, { passive: true });
    }
    return {
      stop: function () {
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('click', onClick);
        window.removeEventListener('keydown', onKey);
        var iv = b.intervals.slice().sort(function (x, y) { return x - y; });
        var mean = iv.length ? iv.reduce(function (a, c) { return a + c; }, 0) / iv.length : 0;
        var variance = iv.length ? iv.reduce(function (a, c) { return a + (c - mean) * (c - mean); }, 0) / iv.length : 0;
        return {
          moves: b.moves, clicks: b.clicks, keys: b.keys, duration_ms: Math.round(now() - b.started),
          median_interval_ms: iv.length ? Math.round(iv[Math.floor(iv.length / 2)] * 100) / 100 : null,
          interval_cv: mean > 0 ? Math.round(Math.sqrt(variance) / mean * 1000) / 1000 : null,
          points: b.points,
        };
      },
    };
  }

  // -------------------------------------------------------------------------
  // Scoring
  // -------------------------------------------------------------------------
  function score(signals) {
    var s = 0;
    var reasons = [];
    function add(points, why) { s += points; reasons.push(why); }
    if (signals.webdriver) add(40, 'navigator.webdriver=true');
    if (signals.cdp_console_getter) add(35, 'CDP Runtime.enable console getter side effect');
    if (signals.cdp_stack) add(30, 'CDP injected stack frame');
    if (signals.cdp_init_script) add(30, 'automation init script global');
    if (signals.no_fine_pointer && /Windows|Mac|Linux/.test(signals.platform || '')) add(15, 'desktop UA without pointer device');
    if (signals.software_gl) add(15, 'software WebGL renderer');
    if (signals.ua_ch_mismatch) add(10, 'User-Agent Client Hints mismatch');
    if (signals.suspicious_heap_limit) add(8, 'headless heap size limit');
    if (signals.plugins === 0) add(5, 'no plugins');
    if (signals.hardware_concurrency && signals.hardware_concurrency <= 2) add(5, 'low core count');
    if (signals.history_flood_ms !== undefined && signals.history_flood_ms < 3) add(8, 'history flood unusually fast');
    return { score: Math.min(100, s), reasons: reasons };
  }

  function detect() {
    var signals = automationSignals();
    var timing = timingProbes();
    var verdict = score(signals);
    var level = verdict.score >= 60 ? 'automated' : (verdict.score >= 25 ? 'suspicious' : 'human');
    return {
      verdict: level,
      score: verdict.score,
      reasons: verdict.reasons,
      signals: signals,
      timing: timing,
      collected_at: new Date().toISOString(),
    };
  }

  global.BotDetect = { detect: detect, timingProbes: timingProbes, automationSignals: automationSignals,
                       startBehaviorCollector: startBehaviorCollector };
  if (typeof module !== 'undefined' && module.exports) module.exports = global.BotDetect;
})(typeof window !== 'undefined' ? window : globalThis);
