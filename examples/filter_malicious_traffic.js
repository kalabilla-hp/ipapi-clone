// Examples from the ipapi.is post "How to Filter Malicious Traffic with ipapi.is".
// Point API_BASE at a running ipapi-clone server (default http://127.0.0.1:3899).
const API_BASE = process.env.IPAPI_BASE || 'http://127.0.0.1:3899';
const KEY = process.env.IPAPI_KEY || '';

async function lookup(ip) {
  const url = `${API_BASE}/?q=${encodeURIComponent(ip)}${KEY ? `&key=${KEY}` : ''}`;
  const res = await fetch(url);
  return res.json();
}

// Example 1 - Using Hosting Detection (is_datacenter) to Combat Malicious Traffic
async function example1(ips) {
  for (const ip of ips) {
    const res = await lookup(ip);
    if (res?.is_datacenter) {
      const providerName = res?.datacenter?.datacenter;
      console.log(`ip ${ip} belongs to the hosting provider "${providerName}"`);
    } else {
      console.log(`ip ${ip} does not belong to a hosting provider. The IP is owned by the organization "${res.company?.name}" with type "${res.company?.type}"`);
    }
  }
}

// Example 2 - Using is_tor and is_abuser Flags to Filter Bad Traffic
// Returns true when the client should be shown a CAPTCHA.
async function shouldShowCaptcha(ip) {
  const res = await lookup(ip);
  return Boolean(res?.is_tor || res?.is_abuser);
}

// Example 3 - Using IP Geolocation to Specify Which Users Have to Solve a CAPTCHA
async function countryRequiresCaptcha(ip, countries = ['CH', 'AU']) {
  const res = await lookup(ip);
  const countryCode = res?.location?.country_code;
  return countries.includes(countryCode);
}

// Example 4 - Using the is_proxy and is_vpn Flags
async function anonymized(ip) {
  const res = await lookup(ip);
  return { proxy: Boolean(res?.is_proxy), vpn: Boolean(res?.is_vpn) };
}

// Express middleware applying the graduated countermeasures from the post.
function ipPolicyMiddleware(options = {}) {
  const {
    blockCountries = [], challengeCountries = [], challengeDatacenters = false,
    challengeAnonymizers = true, throttleLimit = 100,
  } = options;
  const hits = new Map();
  return async function ipPolicy(req, res, next) {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    const res2 = await lookup(ip);
    const country = res2?.location?.country_code;
    // Most severe: block
    if (blockCountries.includes(country)) return res.status(403).end();
    // Severe: block critical resources (example: signup/login)
    // Less severe: SMS verification / moderate: CAPTCHA
    if (challengeCountries.includes(country) || (challengeDatacenters && res2?.is_datacenter) ||
        (challengeAnonymizers && (res2?.is_vpn || res2?.is_proxy || res2?.is_tor)) || res2?.is_abuser) {
      req.ipPolicy = { action: 'captcha', reason: res2 };
      return res.redirect('/showCaptcha');
    }
    // Friendly: throttle
    const n = (hits.get(ip) || 0) + 1;
    hits.set(ip, n);
    if (n > throttleLimit) return res.status(429).end();
    req.ipPolicy = { action: 'allow', reason: res2 };
    return next();
  };
}

module.exports = { lookup, example1, shouldShowCaptcha, countryRequiresCaptcha, anonymized, ipPolicyMiddleware };

if (require.main === module) {
  example1(['67.202.45.218', '77.56.51.229', '133.18.197.52', '89.187.173.68', '108.36.82.42', '45.147.249.251'])
    .catch((e) => { console.error(e); process.exit(1); });
}
