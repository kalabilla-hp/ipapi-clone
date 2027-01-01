/*
 * geo-study.js - client side of the IP Geolocation Accuracy Benchmark.
 *
 * Ground truth collection exactly as described in the ipapi.is benchmark post:
 *   - visitors who agree have their browser's Geolocation API watched for up
 *     to 30 seconds
 *   - it stops at the first fix accurate to 50 m, after five fixes, or eight
 *     seconds after the first one, and the most accurate fix is kept
 *   - positions less accurate than 500 m are dropped (the first study allowed
 *     1,000 m)
 *   - the device clock's UTC offset, connection type and a device fingerprint
 *     that removes duplicates are submitted together with the position
 *   - the bot detector's verdict and a single-use challenge token are sent
 *     with every submission
 *
 * Usage:
 *   GeoStudy.requestLocation({ endpoint: '/app/geoStudy/submit', challenge: '...' })
 */
(function (global) {
  'use strict';

  function collectPosition(options) {
    options = options || {};
    var maxTotalMs = options.maxTotalMs || 30000;
    var maxFixes = options.maxFixes || 5;
    var afterFirstMs = options.afterFirstMs || 8000;
    var targetAccuracy = options.targetAccuracy || 50;
    return new Promise(function (resolve, reject) {
      if (!navigator.geolocation) return reject(new Error('geolocation unavailable'));
      var fixes = [];
      var best = null;
      var firstTs = null;
      var started = Date.now();
      var watchId = null;
      var finished = false;

      function finish(err) {
        if (finished) return;
        finished = true;
        if (watchId !== null) navigator.geolocation.clearWatch(watchId);
        clearTimeout(hardStop);
        if (best) resolve(best);
        else reject(err || new Error('no fix'));
      }

      var hardStop = setTimeout(function () { finish(new Error('timeout')); }, maxTotalMs);

      watchId = navigator.geolocation.watchPosition(function (pos) {
        var c = pos.coords;
        var fix = {
          latitude: c.latitude, longitude: c.longitude, accuracy_m: c.accuracy,
          timestamp: pos.timestamp, altitude: c.altitude, heading: c.heading, speed: c.speed,
        };
        fixes.push(fix);
        if (!best || fix.accuracy_m < best.accuracy_m) best = fix;
        if (firstTs === null) firstTs = Date.now();
        if (fix.accuracy_m <= targetAccuracy) return finish();
        if (fixes.length >= maxFixes) return finish();
        if (Date.now() - firstTs >= afterFirstMs) return finish();
      }, function (err) {
        finish(err);
      }, { enableHighAccuracy: true, timeout: maxTotalMs, maximumAge: 0 });
    });
  }

  // Simple device fingerprint used only to deduplicate samples (first sample of
  // a device within 1 km counts).
  function deviceFingerprint() {
    var parts = [
      navigator.userAgent, navigator.platform, navigator.languages && navigator.languages.join(','),
      screen.width + 'x' + screen.height, screen.colorDepth, navigator.hardwareConcurrency || 0,
      navigator.deviceMemory || 0, Intl.DateTimeFormat().resolvedOptions().timeZone || '',
    ];
    var s = parts.join('|');
    var h = 2166136261;
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return ('00000000' + (h >>> 0).toString(16)).slice(-8);
  }

  function connectionType() {
    var c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    return c ? (c.type || c.effectiveType || 'unknown') : 'unknown';
  }

  async function requestLocation(options) {
    options = options || {};
    var fix = await collectPosition(options);
    if (fix.accuracy_m > 500) {
      // positions less accurate than 500 m are dropped (first study: 1000 m)
      throw new Error('accuracy too low: ' + Math.round(fix.accuracy_m) + ' m');
    }
    var bot = global.BotDetect ? global.BotDetect.detect() : null;
    var payload = {
      latitude: fix.latitude, longitude: fix.longitude, accuracy_m: fix.accuracy_m,
      fix_timestamp: fix.timestamp, utc_offset_minutes: -new Date().getTimezoneOffset(),
      connection_type: connectionType(), device_fp: deviceFingerprint(),
      challenge: options.challenge || '', bot: bot,
    };
    if (options.endpoint) {
      var resp = await fetch(options.endpoint, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
      });
      if (!resp.ok) throw new Error('submit failed: ' + resp.status);
      return resp.json();
    }
    return payload;
  }

  global.GeoStudy = { requestLocation: requestLocation, collectPosition: collectPosition,
                      deviceFingerprint: deviceFingerprint, connectionType: connectionType };
  if (typeof module !== 'undefined' && module.exports) module.exports = global.GeoStudy;
})(typeof window !== 'undefined' ? window : globalThis);
