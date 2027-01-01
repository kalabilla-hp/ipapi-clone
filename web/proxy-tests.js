/*
 * proxy-tests.js - client side of the proxy/VPN detection tests described in
 * Nikolai Tschacher's incolumitas.com posts:
 *   - "7 different ways to detect Proxies" (Oct 2021)
 *   - "Detecting Proxies and VPN's with Latency Measurements" (Jun 2021)
 *   - "Is this a valid method to detect Proxies?" (Nov 2021)
 *   - "TCP/IP Fingerprinting for VPN and Proxy Detection" (Mar 2021)
 *   - "Browser based Port Scanning with JavaScript" (Jan 2021)
 *   - "Fingerprinting TLS" (Jan 2022)
 *
 * Tests:
 *   1. WebSocket latency vs server-measured TCP handshake RTT (latency test)
 *   2. WebRTC STUN leak (real IP vs HTTP IP)
 *   3. TCP/IP fingerprint OS vs User-Agent OS (server side verdict)
 *   4. Open ports: localhost proxy/VPN port scan (9050/9150 Tor, 3128, 1080, 8080)
 *   5. Datacenter IP test (API is_datacenter)
 *   6. DNS leak test (server side: resolver IP vs client IP)
 *   7. HTTP proxy headers test (server side: Via, X-Forwarded-For, ...)
 *   +  IP timezone vs browser timezone mismatch
 */
(function (global) {
  'use strict';

  function median(values) {
    if (!values.length) return 0;
    var v = values.slice().sort(function (a, b) { return a - b; });
    var h = Math.floor(v.length / 2);
    return v.length % 2 ? v[h] : (v[h - 1] + v[h]) / 2;
  }

  // 1. WebSocket echo latency: N=10 messages, median round-trip.
  function websocketLatency(wsUrl, n) {
    n = n || 10;
    return new Promise(function (resolve, reject) {
      var socket;
      try { socket = new WebSocket(wsUrl); } catch (e) { return reject(e); }
      var latencies = [];
      var sent = 0;
      var timeout = setTimeout(function () { try { socket.close(); } catch (e) {} reject(new Error('timeout')); }, 10000);
      socket.onopen = function () {
        socket.send(JSON.stringify({ type: 'ws-latency', ts: performance.now() }));
        sent++;
      };
      socket.onmessage = function (ev) {
        try {
          var msg = JSON.parse(ev.data);
          if (typeof msg.ts === 'number') latencies.push(performance.now() - msg.ts);
        } catch (e) { /* ignore */ }
        if (sent < n) {
          socket.send(JSON.stringify({ type: 'ws-latency', ts: performance.now() }));
          sent++;
        } else {
          clearTimeout(timeout);
          try { socket.close(); } catch (e) {}
          resolve({ median_ms: median(latencies), samples: latencies });
        }
      };
      socket.onerror = function () { clearTimeout(timeout); reject(new Error('ws error')); };
    });
  }

  // 2. WebRTC leak: collect ICE candidate IPs via a STUN server.
  function webrtcLeak(stunUrl) {
    stunUrl = stunUrl || 'stun:stun.l.google.com:19302';
    return new Promise(function (resolve) {
      var ips = {};
      var PC = window.RTCPeerConnection || window.mozRTCPeerConnection || window.webkitRTCPeerConnection;
      if (!PC) return resolve({ supported: false, ips: [] });
      var pc;
      try { pc = new PC({ iceServers: [{ urls: stunUrl }] }); } catch (e) { return resolve({ supported: false, ips: [] }); }
      var re = /([0-9]{1,3}(\.[0-9]{1,3}){3}|[a-f0-9]{1,4}(:[a-f0-9]{1,4}){7})/g;
      function add(ip) { ips[ip] = true; }
      pc.createDataChannel('');
      pc.onicecandidate = function (ice) {
        if (ice && ice.candidate && ice.candidate.candidate) {
          var m = ice.candidate.candidate.match(re);
          if (m) m.forEach(add);
        }
      };
      pc.createOffer().then(function (offer) {
        return pc.setLocalDescription(offer);
      }).catch(function () {});
      setTimeout(function () {
        try { pc.close(); } catch (e) {}
        resolve({ supported: true, ips: Object.keys(ips) });
      }, 2500);
    });
  }

  // 3. OS inferred from User-Agent, to compare with the server-side TCP/IP
  // fingerprint (p0f-style: TTL, window size, MSS, TCP options of the SYN).
  function uaOS() {
    var ua = navigator.userAgent;
    if (/Windows NT 10\.0/.test(ua)) return 'Windows 10/11';
    if (/Windows NT 6\.3/.test(ua)) return 'Windows 8.1';
    if (/Windows NT 6\.1/.test(ua)) return 'Windows 7';
    if (/Android/.test(ua)) return 'Android';
    if (/iPhone|iPad|iPod/.test(ua)) return 'iOS';
    if (/Mac OS X/.test(ua)) return 'macOS';
    if (/CrOS/.test(ua)) return 'ChromeOS';
    if (/Linux/.test(ua)) return 'Linux';
    return 'unknown';
  }

  // 4. Browser-based localhost port scan (WebSocket timing side channel).
  // Open ports complete the TCP handshake quickly; closed ports fail fast too,
  // but an open service that speaks another protocol causes a WebSocket
  // handshake error after the connection succeeded (timing/error pattern).
  function scanLocalhost(ports, timeoutMs) {
    ports = ports || [9050, 9150, 3128, 1080, 8080, 8888, 8118, 10809];
    timeoutMs = timeoutMs || 1200;
    return Promise.all(ports.map(function (port) {
      return new Promise(function (resolve) {
        var started = performance.now();
        var ws;
        var done = false;
        function finish(open) {
          if (done) return;
          done = true;
          try { ws && ws.close(); } catch (e) {}
          resolve({ port: port, reachable: open, ms: Math.round(performance.now() - started) });
        }
        try {
          ws = new WebSocket('ws://127.0.0.1:' + port + '/');
        } catch (e) {
          return finish(false);
        }
        ws.onopen = function () { finish(true); };
        ws.onerror = function () {
          // An open non-WebSocket service yields a handshake error; a closed
          // port yields a connection error. Both fire onerror, so we use the
          // timing: connection refused is near-instant, a handshake takes a
          // round trip.
          finish(performance.now() - started > 8);
        };
        setTimeout(function () { finish(false); }, timeoutMs);
      });
    }));
  }

  // 5-7. Server-side verdicts are fetched from the test endpoint which returns
  // {proxy_headers, tcp_os, dns_resolver_ip, handshake_rtt_ms, tls_fingerprint}.
  function fetchServerVerdict(endpoint) {
    return fetch(endpoint, { credentials: 'omit' }).then(function (r) { return r.json(); });
  }

  // IP timezone vs browser timezone mismatch
  function timezoneTest(ipTimezone) {
    var browserTz = '';
    try { browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) {}
    var offset = new Date().getTimezoneOffset();
    return {
      browser_timezone: browserTz,
      ip_timezone: ipTimezone || '',
      mismatch: !!(ipTimezone && browserTz && ipTimezone !== browserTz),
      browser_utc_offset_minutes: -offset,
    };
  }

  async function runAll(opts) {
    opts = opts || {};
    var result = { ua_os: uaOS() };
    if (opts.wsUrl) {
      try { result.ws_latency = await websocketLatency(opts.wsUrl, opts.wsSamples || 10); } catch (e) { result.ws_latency = { error: String(e) }; }
    }
    result.webrtc = await webrtcLeak(opts.stunUrl);
    result.localhost_scan = await scanLocalhost(opts.ports, opts.scanTimeoutMs);
    if (opts.serverEndpoint) {
      try { result.server = await fetchServerVerdict(opts.serverEndpoint); } catch (e) { result.server = { error: String(e) }; }
    }
    if (opts.ipTimezone) result.timezone = timezoneTest(opts.ipTimezone);
    // Heuristic verdict: WebRTC IP differs from HTTP IP, or browser timezone
    // differs from IP timezone, or the latency delta is large.
    var signals = [];
    if (result.webrtc && result.webrtc.ips && opts.httpIp && result.webrtc.ips.some(function (ip) { return ip !== opts.httpIp && !/^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(ip); })) {
      signals.push('webrtc_ip_mismatch');
    }
    if (result.timezone && result.timezone.mismatch) signals.push('timezone_mismatch');
    if (result.ws_latency && result.server && result.server.handshake_rtt_ms &&
        result.ws_latency.median_ms > result.server.handshake_rtt_ms * 2 + 20) {
      signals.push('latency_delta');
    }
    if (result.server && result.server.proxy_headers && result.server.proxy_headers.length) signals.push('proxy_headers');
    if (result.server && result.server.tcp_os && opts.uaOS && result.server.tcp_os !== result.ua_os) signals.push('tcp_os_mismatch');
    result.signals = signals;
    result.proxy_suspected = signals.length > 0;
    return result;
  }

  global.ProxyTests = {
    runAll: runAll, websocketLatency: websocketLatency, webrtcLeak: webrtcLeak, uaOS: uaOS,
    scanLocalhost: scanLocalhost, timezoneTest: timezoneTest,
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = global.ProxyTests;
})(typeof window !== 'undefined' ? window : globalThis);
