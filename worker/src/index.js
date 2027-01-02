// ipapi-clone Cloudflare Worker API
//
// Serves the ipapi.is-compatible response schema from a compact D1 bucket
// layout produced by pipelines/export_worker_data.py:
//   b:<a.b>  -> "<header json>\n<payload>"  (/16 bucket, /24 slices)
//   g:<b14>  -> JSON of records spanning a /24, per /14
//   a:<asn>>8>, p:<asn>>8> -> ASN records / ASN prefixes, 256 per row
// Free-plan friendly: 3-4 D1 row reads per lookup, a few KB of JSON parsed,
// no external fetches, no paid features.

import COUNTRIES from "./countries.js";

const TBL_RANGE = {
  whois: [0, 1], wc: [0, 1], hosting: [0, 1], geo: [0, 1], rdns: [0, 0], vpn: [0, 1],
  tor: [0, 0], abuse: [0, 1], crawlers: [0, 1], cloud: [0, 1], anon: [0, 0], proxy: [0, 1],
};

const BOGONS = [
  [0x00000000, 0x00FFFFFF], [0x0A000000, 0x0AFFFFFF], [0x64400000, 0x647FFFFF],
  [0x7F000000, 0x7FFFFFFF], [0xA9FE0000, 0xA9FEFFFF], [0xAC100000, 0xAC1FFFFF],
  [0xC0000000, 0xC00000FF], [0xC0000200, 0xC00002FF], [0xC01FC400, 0xC01FC4FF],
  [0xC034C100, 0xC034C1FF], [0xC0586300, 0xC05863FF], [0xC0A80000, 0xC0A8FFFF],
  [0xC0AF3000, 0xC0AF30FF], [0xC6120000, 0xC613FFFF], [0xC6336400, 0xC63364FF],
  [0xCB007100, 0xCB0071FF], [0xE0000000, 0xFFFFFFFF],
];

const MOBILE_HINTS = ["mobile", "wireless", "cellular", "mobility", "t-mobile", "vodafone", "airtel", "jio",
  "verizon wireless", "at&t mobility", "orange mobile", "telekom mobile", "sprint", "telcel", "claro",
  "movistar", "o2 ", "three", "telefonica moviles", "china mobile", "china unicom", "docomo", "softbank",
  "kddi", "sk telecom", "kt corp", "lg uplus", "etisalat", "zain", "mtn", "safaricom", "globe telecom",
  "smart communications", "turkcell", "telia mobile", "tele2", "lycamobile", "giffgaff"];

const CRAWLER_SUFFIXES = [
  ["googlebot.com", "GoogleBot"], ["google.com", "GoogleBot"], ["search.msn.com", "BingBot"],
  ["applebot.apple.com", "AppleBot"], ["baidu.com", "BaiduSpider"], ["baidu.jp", "BaiduSpider"],
  ["yandex.ru", "YandexBot"], ["yandex.net", "YandexBot"], ["yandex.com", "YandexBot"],
  ["ahrefs.com", "AhrefsBot"], ["semrush.com", "SemrushBot"], ["duckduckgo.com", "DuckDuckGoBot"],
  ["petalsearch.com", "PetalBot"], ["bytespider.com", "ByteSpider"], ["bytedance.com", "ByteSpider"],
  ["amazonbot.amazon", "AmazonBot"], ["facebook.com", "FacebookBot"], ["twitter.com", "TwitterBot"],
  ["uptimerobot.com", "UptimeRobot"], ["stripe.com", "StripeWebhook"], ["openai.com", "ChatGPTUser"],
  ["anthropic.com", "ClaudeBot"], ["claude.ai", "ClaudeBot"],
];

const ANYCAST_DNS = new Set([0x01010101, 0x01000001, 0x08080808, 0x08080404, 0x09090909, 0x0909090A,
  0xD043DEEE, 0xD043DEDE, 0x4A7D7677, 0xC0000200]);

function ipToUint(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
function uintToIp(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}
function isBogon(n) {
  for (const [a, b] of BOGONS) if (n >= a && n <= b) return true;
  return false;
}
function labelScore(score) {
  const pct = score * 100;
  if (pct > 20) return "Very High";
  if (pct >= 3) return "High";
  if (pct >= 0.85) return "Elevated";
  if (pct >= 0.05) return "Low";
  return "Very Low";
}
function fmtScore(score) {
  return Number(score || 0).toFixed(4) + " (" + labelScore(Number(score || 0)) + ")";
}
function looksMobile(name) {
  const n = (name || "").toLowerCase();
  return MOBILE_HINTS.some((m) => n.includes(m));
}
function egressFromOrg(name) {
  const n = (name || "").toLowerCase();
  if (n.includes("zscaler")) return ["secure_web_gateway", "Zscaler"];
  if (n.includes("netskope")) return ["secure_web_gateway", "Netskope"];
  if (n.includes("forcepoint")) return ["secure_web_gateway", "Forcepoint"];
  if (n.includes("cato networks")) return ["secure_web_gateway", "Cato Networks"];
  if (n.includes("cisco umbrella") || n.includes("opendns")) return ["secure_web_gateway", "Cisco Umbrella"];
  if (n.includes("icloud private relay") || n.includes("private relay")) return ["private_relay", "iCloud Private Relay"];
  if (n.includes("cloudflare") && n.includes("warp")) return ["private_relay", "Cloudflare WARP"];
  if (n.includes("starlink") || n.includes("space exploration")) return ["satellite", "Starlink"];
  if (n.includes("viasat")) return ["satellite", "Viasat"];
  if (n.includes("hughesnet") || n.includes("hughes network")) return ["satellite", "HughesNet"];
  if (n.includes("inmarsat")) return ["satellite", "Inmarsat"];
  if (n.includes("proofpoint")) return ["email_gateway", "Proofpoint"];
  if (n.includes("mimecast")) return ["email_gateway", "Mimecast"];
  if (n.includes("barracuda")) return ["email_gateway", "Barracuda"];
  return null;
}
function crawlerFromHost(hostname) {
  const h = (hostname || "").toLowerCase();
  for (const [suf, name] of CRAWLER_SUFFIXES) {
    if (h === suf || h.endsWith("." + suf)) return name;
  }
  return false;
}
function tzInfo(tz) {
  if (!tz) return {};
  try {
    const now = new Date();
    const fmt = new Intl.DateTimeFormat("en-CA", {
      timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false, timeZoneName: "longOffset",
    });
    const parts = Object.fromEntries(fmt.formatToParts(now).map((p) => [p.type, p.value]));
    let offStr = parts.timeZoneName || "GMT+00:00";
    offStr = offStr.replace("GMT", "").replace("UTC", "") || "+00:00";
    if (offStr === "Z") offStr = "+00:00";
    if (/^[+-]\d{2}$/.test(offStr)) offStr += ":00";
    const local = `${parts.year}-${parts.month}-${parts.day}T${parts.hour === "24" ? "00" : parts.hour}:${parts.minute}:${parts.second}${offStr}`;
    const jan = new Intl.DateTimeFormat("en-US", { timeZone: tz, timeZoneName: "shortOffset" }).formatToParts(new Date(Date.UTC(now.getUTCFullYear(), 0, 15)));
    const jul = new Intl.DateTimeFormat("en-US", { timeZone: tz, timeZoneName: "shortOffset" }).formatToParts(new Date(Date.UTC(now.getUTCFullYear(), 6, 15)));
    const off = (arr) => (arr.find((p) => p.type === "timeZoneName") || {}).value || "";
    const isDst = off(jan) !== off(jul) && off(fmt.formatToParts(now)) === off(jul);
    return { local_time: local, local_time_unix: Math.floor(now.getTime() / 1000), is_dst: isDst, utcoffset: offStr };
  } catch (e) {
    return {};
  }
}

async function kvGet(env, key) {
  try {
    const v = await env.DB.prepare("SELECT v FROM kv WHERE k = ?").bind(key).first("v");
    return v || null;
  } catch (e) {
    return null;
  }
}

function inRange(tbl, r, ip) {
  if (tbl === "rdns" || tbl === "tor" || tbl === "anon") return r[0] === ip;
  return r[0] <= ip && ip <= r[1];
}
function smallest(list, tbl) {
  let best = null, bestSize = Infinity;
  for (const r of list) {
    const [a, b] = TBL_RANGE[tbl];
    const size = (r[b] - r[a]) >>> 0;
    if (size < bestSize || (size === bestSize && best && !best[4] && r[4])) { best = r; bestSize = size; }
  }
  return best;
}

async function gather(env, ip) {
  const out = {};
  const add = (obj) => {
    if (!obj) return;
    for (const tbl of Object.keys(obj)) {
      if (!Array.isArray(obj[tbl])) continue;
      const arr = out[tbl] || (out[tbl] = []);
      for (const r of obj[tbl]) {
        let rec = r;
        if (typeof rec === "string") {
          try { rec = JSON.parse(rec); } catch (e) { continue; }
        }
        if (Array.isArray(rec) && inRange(tbl, rec, ip)) arr.push(rec);
      }
    }
  };
  const b16 = ip >>> 16;
  const val = await kvGet(env, "b:" + ((b16 >>> 8) & 255) + "." + (b16 & 255));
  if (val) {
    const nl = val.indexOf("\n");
    if (nl > 0) {
      try {
        const header = JSON.parse(val.slice(0, nl));
        const sub = String((ip >>> 8) & 255);
        const ent = header.s && header.s[sub];
        if (ent) {
          let payload, base = 0;
          if (ent[0] === 0) {
            payload = val.slice(nl + 1);
          } else {
            const partKey = "b:" + ((b16 >>> 8) & 255) + "." + (b16 & 255) + ":" + ent[0];
            payload = (await kvGet(env, partKey)) || "";
          }
          if (payload) add(JSON.parse(payload.slice(base + ent[1], base + ent[1] + ent[2])));
        }
      } catch (e) { /* ignore corrupt slice */ }
    }
  }
  const gval = await kvGet(env, "g:" + (ip >>> 18));
  if (gval) {
    try { add(JSON.parse(gval)); } catch (e) { /* ignore */ }
  }
  // compact BGP route table: one row per /10 (n:<b10>)
  const nval = await kvGet(env, "n:" + (ip >>> 22));
  if (nval) {
    try {
      const routes = JSON.parse(nval);
      const bgp = [];
      for (const r of routes) {
        if (Array.isArray(r) && r[0] <= ip && ip <= r[1]) bgp.push(r);
      }
      if (bgp.length) out.bgp = bgp;
    } catch (e) { /* ignore */ }
  }
  return out;
}

function pickCompany(w) {
  if (!w) return null;
  const c = {
    name: w[4], abuser_score: fmtScore(w[17]), domain: w[5], type: w[16],
    network: uintToIp(w[0]) + " - " + uintToIp(w[1]),
  };
  if (w[3]) c.netname = w[3];
  return c;
}

async function lookupV4(env, ip, keyed, geolocMeta, allCompanies) {
  const start = performance.now();
  const cands = await gather(env, ip);
  const whoisAll = (cands.whois || []).slice().sort((a, b) => ((a[1] - a[0]) >>> 0) - ((b[1] - b[0]) >>> 0));
  const w = whoisAll.length ? whoisAll[0] : null;
  const hostRec = smallest(cands.hosting || [], "hosting");
  const geoRecs = (cands.geo || []).slice().sort((a, b) => (b[9] - a[9]) || (((a[1] - a[0]) >>> 0) - ((b[1] - b[0]) >>> 0)));
  const geo = geoRecs.length ? geoRecs[0] : null;
  const wc = smallest(cands.wc || [], "wc");
  const cloud = smallest(cands.cloud || [], "cloud");
  const bgp = smallest(cands.rdns ? cands.bgp || [] : cands.bgp || [], "whois");
  const bgpRec = (() => {
    const arr = (cands.bgp || []).filter((r) => r[0] <= ip && ip <= r[1]).sort((a, b) => ((a[1] - a[0]) >>> 0) - ((b[1] - b[0]) >>> 0));
    return arr.length ? arr[0] : null;
  })();
  const rdns = (cands.rdns || []).find((r) => r[0] === ip) || null;
  const vpnRecs = (cands.vpn || []).filter((r) => r[0] <= ip && ip <= r[1]).sort((a, b) => ((a[1] - a[0]) >>> 0) - ((b[1] - b[0]) >>> 0));
  const vpn = vpnRecs.length ? vpnRecs[0] : null;
  const tor = (cands.tor || []).find((r) => r[0] === ip) || null;
  const abuseRecs = (cands.abuse || []).filter((r) => r[0] <= ip && ip <= r[1]).sort((a, b) => ((a[1] - a[0]) >>> 0) - ((b[1] - b[0]) >>> 0));
  const abuse = abuseRecs.length ? abuseRecs[0] : null;
  const crawlerRec = (cands.crawlers || []).find((r) => r[0] <= ip && ip <= r[1]) || null;
  const anon = (cands.anon || []).find((r) => r[0] === ip) || null;
  const proxy = (cands.proxy || []).some((r) => r[0] <= ip && ip <= r[1]);

  // ASN lookup (only when needed)
  let asnRec = null;
  if (bgpRec) {
    const asn = bgpRec[3];
    const chunk = await kvGet(env, "a:" + (asn >>> 8));
    if (chunk) {
      try {
        const obj = JSON.parse(chunk);
        const a = obj[String(asn)];
        if (a) asnRec = a;
      } catch (e) { /* ignore */ }
    }
  }

  const hostname = rdns && rdns[2] ? rdns[2] : "";
  const bogon = isBogon(ip);
  const orgName = (w && w[4]) || (asnRec && asnRec[1]) || (cloud && cloud[2]) || "";
  const egress = egressFromOrg(orgName) || (cloud ? egressFromOrg(cloud[2]) : null);
  const isSatellite = !!(egress && egress[0] === "satellite");
  const isMobile = !isSatellite && looksMobile(orgName);
  let isAnycast = !!(ANYCAST_DNS.has(ip) || (cloud && (cloud[2] === "Cloudflare" || cloud[5] === "CLOUDFRONT")));
  if (cloud && cloud[5] === "CLOUDFRONT") isAnycast = true;
  let isDatacenter = !!(cloud || hostRec || (w && w[16] === "hosting") || (asnRec && asnRec[7] === "hosting"));
  if (egress && (egress[0] === "secure_web_gateway" || egress[0] === "satellite")) isDatacenter = false;
  if (egress && egress[0] === "private_relay") isDatacenter = true;
  const isTor = !!tor;
  const isVPN = !!vpn || !!anon;
  const isAbuser = !!abuse;
  const crawler = crawlerRec ? crawlerRec[2] : crawlerFromHost(hostname);

  // location
  let location = null;
  let countryCC = "";
  let lat = 0, lon = 0, city = "", state = "", acc = "";
  if (geo) {
    countryCC = geo[2] || "";
    city = geo[4] || "";
    state = geo[3] || "";
    lat = geo[5] === null ? 0 : Number(geo[5]);
    lon = geo[6] === null ? 0 : Number(geo[6]);
    acc = geo[12] || "LOW";
  }
  if (!countryCC && wc) countryCC = wc[2] || "";
  if (!countryCC && w && w[6] && w[6].length === 2) countryCC = w[6].toUpperCase();
  if (countryCC && countryCC.length === 2) {
    const cm = COUNTRIES[countryCC.toUpperCase()] || {};
    if (!geo || geo[7] !== "city") {
      if (!lat && !lon) { lat = cm.lat || 0; lon = cm.lon || 0; }
    }
    if (!acc) acc = (geo && geo[7] === "city") ? "MEDIUM" : "LOW";
    location = {
      is_eu_member: !!cm.is_eu_member, calling_code: cm.calling_code || "", currency_code: cm.currency_code || "",
      continent: cm.continent || "", country: cm.name || "", country_code: countryCC.toUpperCase(),
      state: state, city: city, latitude: lat, longitude: lon, zip: "", accuracy: acc,
    };
    if (cm.timezone) {
      location.timezone = cm.timezone;
      Object.assign(location, tzInfo(cm.timezone));
    }
    if (geolocMeta) location.geofeed = [];
  }

  if (!keyed) {
    const resp = { ip: uintToIp(ip), hostname: hostname || null, is_bogon: bogon };
    resp.company = w && w[4] ? w[4] : null;
    if (asnRec) resp.asn = "AS" + asnRec[0] + " " + (asnRec[1] || asnRec[2] || "");
    else resp.asn = null;
    if (location) {
      resp.city = location.city || null; resp.region = location.state || null; resp.country = location.country || null;
      resp.lat = location.latitude; resp.lon = location.longitude; resp.timezone = location.timezone || null;
    } else {
      resp.city = null; resp.region = null; resp.country = null; resp.lat = null; resp.lon = null; resp.timezone = null;
    }
    resp.docs = "https://ipapi.is/free-tier.html?ref=api";
    return resp;
  }

  const resp = {
    ip: uintToIp(ip), rir: w && w[2] ? w[2] : null, hostname: hostname || null,
    is_bogon: bogon, is_mobile: isMobile, is_satellite: isSatellite, is_anycast: !!isAnycast,
    is_crawler: crawler, is_datacenter: isDatacenter, is_tor: isTor, is_proxy: proxy,
    is_vpn: isVPN, is_abuser: isAbuser, company: null, location: location,
  };
  if (bogon) { resp.elapsed_ms = Math.round((performance.now() - start) * 100) / 100; return resp; }
  if (egress) resp.egress_service = { type: egress[0], provider: egress[1] };
  if (isAbuser) resp.abuser = { source_count: abuse[2], total_sources: 25 };
  if (isDatacenter) {
    const dc = {};
    if (cloud) {
      dc.datacenter = cloud[2]; if (cloud[3]) dc.domain = cloud[3];
      dc.network = uintToIp(cloud[0]) + " - " + uintToIp(cloud[1]);
      if (cloud[4]) dc.region = cloud[4];
      if (cloud[5]) dc.service = cloud[5];
      try {
        const extra = JSON.parse(cloud[6] || "{}");
        if (cloud[2] === "Amazon AWS") {
          if (extra.network_border_group) dc.network_border_group = extra.network_border_group;
        } else if (cloud[2] === "Microsoft Azure") {
          dc.platform = extra.platform; dc.systemService = cloud[5]; dc.regionId = extra.regionId; dc.scope = extra.scope;
        }
      } catch (e) { /* ignore */ }
    } else if (hostRec) {
      dc.datacenter = hostRec[2]; if (hostRec[3]) dc.domain = hostRec[3];
      dc.network = uintToIp(hostRec[0]) + " - " + uintToIp(hostRec[1]);
    } else if (w) {
      dc.datacenter = w[4]; dc.network = uintToIp(w[0]) + " - " + uintToIp(w[1]);
    } else if (asnRec) {
      dc.datacenter = asnRec[1] || asnRec[2]; dc.network = bgpRec ? bgpRec[2] : "";
    }
    resp.datacenter = dc;
  }
  if (isVPN) {
    const vo = {};
    if (vpn) {
      vo.ip = uintToIp(ip); vo.service = vpn[2];
      if (vpn[3]) vo.url = vpn[3];
      if (vpn[4]) vo.type = vpn[4];
      if (vpn[5]) { vo.last_seen = vpn[5]; vo.last_seen_str = new Date(vpn[5]).toISOString(); }
      if (vpn[6]) vo.exit_node_region = vpn[6];
      if (vpn[7]) vo.country_code = vpn[7];
      if (vpn[8]) vo.city_name = vpn[8];
      if (vpn[9] !== null && vpn[9] !== undefined) vo.latitude = vpn[9];
      if (vpn[10] !== null && vpn[10] !== undefined) vo.longitude = vpn[10];
      if (vpn[11]) vo.hostname = vpn[11];
    } else {
      vo.is_vpn = true; vo.service = ""; vo.url = "";
      if (anon && anon[1]) vo.rule = anon[1];
    }
    resp.vpn = vo;
  }
  if (allCompanies) {
    resp.company = whoisAll.map(pickCompany);
    resp.rir = null;
  } else if (w) {
    resp.company = pickCompany(w);
    if (w[9] || w[10]) resp.abuse = { name: w[10] || "", address: w[11] || "", email: w[9] || "", phone: w[12] || "" };
  }
  if (asnRec) {
    const ao = {
      asn: asnRec[0], abuser_score: fmtScore(asnRec[11]), descr: asnRec[2],
      country: (asnRec[3] || "").toLowerCase(), active: !!asnRec[10], org: asnRec[1],
      domain: asnRec[6], abuse: asnRec[5], type: asnRec[7], rir: asnRec[4],
    };
    if (bgpRec) ao.route = bgpRec[2];
    if (asnRec[8]) ao.created = asnRec[8];
    if (asnRec[9]) ao.updated = asnRec[9];
    resp.asn = ao;
  }
  resp.elapsed_ms = Math.round((performance.now() - start) * 100) / 100;
  return resp;
}

async function lookupASN(env, q, start) {
  const m = /^AS(\d+)$/i.exec(q.trim());
  if (!m) return errorJSON("Invalid IP Address or AS Number", "ERR_INVALID_IP_OR_ASN", 400, start);
  const asn = parseInt(m[1], 10);
  const chunk = await kvGet(env, "a:" + (asn >>> 8));
  let a = null;
  if (chunk) { try { a = JSON.parse(chunk)[String(asn)] || null; } catch (e) { /* ignore */ } }
  if (!a) return { error: "No data for ASN " + asn };
  const out = {
    asn: a[0], abuser_score: fmtScore(a[11]), descr: a[2], country: (a[3] || "").toLowerCase(),
    active: !!a[10], org: a[1], domain: a[6], abuse: a[5], type: a[7], rir: a[4],
  };
  if (a[8]) out.created = a[8];
  if (a[9]) out.updated = a[9];
  const pchunk = await kvGet(env, "p:" + (asn >>> 8));
  let prefixes = [];
  if (pchunk) { try { prefixes = JSON.parse(pchunk)[String(asn)] || []; } catch (e) { /* ignore */ } }
  out.prefixes = prefixes;
  out.prefixesIPv6 = [];
  out.elapsed_ms = Math.round((performance.now() - start) * 100) / 100;
  return out;
}

function errorJSON(msg, code, status, start) {
  return { error: msg, error_code: code, elapsed_ms: Math.round((performance.now() - start) * 100) / 100 };
}

async function lookup(env, q, keyed, pretty, geolocMeta, allCompanies) {
  const start = performance.now();
  q = (q || "").trim();
  if (/^AS\d+$/i.test(q)) {
    if (!keyed) return { body: errorJSON("API key required for ASN queries", "ERR_FORBIDDEN_API_KEY_REQUIRED", 403, start), status: 403 };
    return { body: await lookupASN(env, q, start), status: 200 };
  }
  if (q.includes(":")) {
    // IPv6: minimal response
    const bogon = q === "::1" || q.startsWith("fe80") || q.startsWith("fc") || q.startsWith("fd") || q.startsWith("2001:db8");
    const body = {
      ip: q, rir: null, hostname: null, is_bogon: bogon, is_mobile: false, is_satellite: false, is_anycast: false,
      is_crawler: false, is_datacenter: false, is_tor: false, is_proxy: false, is_vpn: false, is_abuser: false,
      company: null, location: null,
    };
    if (keyed) body.elapsed_ms = Math.round((performance.now() - start) * 100) / 100;
    else body.docs = "https://ipapi.is/free-tier.html?ref=api";
    return { body, status: 200 };
  }
  const ip = ipToUint(q);
  if (ip === null) return { body: errorJSON("Invalid IP Address or AS Number", "ERR_INVALID_IP_OR_ASN", 400, start), status: 400 };
  const body = await lookupV4(env, ip, keyed, geolocMeta, allCompanies);
  return { body, status: 200 };
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Authorization, X-API-Key, Content-Type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  };
}
function jsonResponse(obj, pretty, status) {
  return new Response(JSON.stringify(obj, null, pretty ? 2 : 0), {
    status: status || 200, headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders() },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders() });
    if (request.method !== "GET" && request.method !== "POST") {
      return jsonResponse(errorJSON("Method not allowed", "ERR_INVALID_HTTP_METHOD", 405, performance.now()), false, 405);
    }
    const params = {};
    for (const [k, v] of url.searchParams) params[k] = v;
    let body = null;
    if (request.method === "POST") {
      try {
        body = await request.json();
      } catch (e) {
        return jsonResponse(errorJSON("Invalid JSON body", "ERR_INVALID_JSON_BODY", 400, performance.now()), false, 400);
      }
      for (const k of ["q", "query", "ip", "as", "asn", "key", "api_key", "apiKey", "format", "pretty", "geoloc_meta", "all_companies"]) {
        if (body[k] !== undefined && body[k] !== null) params[k] = String(body[k]);
      }
    }
    let format = params.format || params.fmt || params.output || "";
    const pathName = url.pathname.replace(/^\/+/, "");
    if (["json", "csv", "text", "html", "toon"].includes(pathName) && !format) format = pathName;
    const pretty = params.pretty === "1" || (request.headers.get("User-Agent") || "").includes("Mozilla");
    const geolocMeta = params.geoloc_meta === "1" || params.geolocMeta === "1";
    const allCompanies = params.all_companies === "1";

    let key = "";
    const auth = request.headers.get("Authorization") || "";
    if (auth.toLowerCase().startsWith("bearer ")) key = auth.slice(7).trim();
    else if (request.headers.get("X-API-Key")) key = request.headers.get("X-API-Key");
    else if (params.key || params.api_key || params.apiKey) key = params.key || params.api_key || params.apiKey;
    else if (body && typeof body.key === "string") key = body.key;

    const validKeys = (env.API_KEYS || "demo").split(",").map((s) => s.trim()).filter(Boolean);
    let keyed = false;
    if (key) {
      if (!validKeys.includes(key)) {
        return jsonResponse(errorJSON("The key is unknown or disabled", "ERR_FORBIDDEN_INVALID_API_KEY", 403, performance.now()), false, 403);
      }
      keyed = true;
    }

    // bulk POST
    if (body && Array.isArray(body.ips)) {
      if (!keyed) return jsonResponse(errorJSON("API key required for bulk lookups", "ERR_FORBIDDEN_API_KEY_REQUIRED", 403, performance.now()), false, 403);
      const entries = [...new Set(body.ips.filter((x) => typeof x === "string" && x))];
      if (!entries.length) return jsonResponse(errorJSON("ips holds no valid entry", "ERR_INVALID_BULK_INPUT_EMPTY", 400, performance.now()), false, 400);
      if (entries.length > 1000) return jsonResponse(errorJSON("More than 1,000 unique entries in ips", "ERR_BULK_LIMIT_EXCEEDED", 400, performance.now()), false, 400);
      const out = {};
      const start = performance.now();
      for (const e of entries) {
        const r = await lookup(env, e, true, false, false, false);
        out[e] = r.body;
      }
      out.total_elapsed_ms = Math.round((performance.now() - start) * 100) / 100;
      return jsonResponse(out, pretty, 200);
    }

    // raw whois endpoint
    if (params.whois) {
      const ip = ipToUint(params.whois);
      if (ip === null) return jsonResponse(errorJSON("Invalid IP Address", "ERR_INVALID_IP_OR_ASN", 400, performance.now()), false, 400);
      const c = await gather(env, ip);
      const arr = (c.whois || []).filter((r) => r[0] <= ip && ip <= r[1]).sort((a, b) => ((a[1] - a[0]) >>> 0) - ((b[1] - b[0]) >>> 0));
      if (!arr.length) return jsonResponse({ error: "No WHOIS record" }, pretty, 200);
      const w = arr[0];
      return jsonResponse({ start: uintToIp(w[0]), end: uintToIp(w[1]), rir: w[2], network: uintToIp(w[0]) + " - " + uintToIp(w[1]), raw: w[15] }, pretty, 200);
    }

    let q = params.q || params.query || params.ip || params.as || params.asn || "";
    if (!q) q = request.headers.get("CF-Connecting-IP") || "";
    const res = await lookup(env, q, keyed, pretty, geolocMeta, allCompanies);
    if (format && format !== "json" && res.status === 200) {
      if (format === "text") {
        const lines = ["ip", "rir", "hostname", "is_datacenter", "is_vpn", "is_tor", "is_proxy", "is_abuser", "elapsed_ms"]
          .map((k) => k + ": " + res.body[k]).join("\n");
        return new Response(lines + "\n", { headers: { "Content-Type": "text/plain; charset=utf-8", ...corsHeaders() } });
      }
      if (format === "csv") {
        const keys = ["ip", "rir", "hostname", "is_datacenter", "is_vpn", "is_tor", "is_proxy", "is_abuser"];
        const csv = keys.join(",") + "\n" + keys.map((k) => JSON.stringify(res.body[k] === undefined ? "" : res.body[k])).join(",") + "\n";
        return new Response(csv, { headers: { "Content-Type": "text/csv; charset=utf-8", ...corsHeaders() } });
      }
      if (format === "html") {
        return new Response("<!doctype html><meta charset=utf-8><title>ipapi-clone</title><pre>" +
          JSON.stringify(res.body, null, 2).replace(/</g, "&lt;") + "</pre>",
          { headers: { "Content-Type": "text/html; charset=utf-8", ...corsHeaders() } });
      }
    }
    return jsonResponse(res.body, pretty, res.status);
  },
};
