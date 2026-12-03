import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import type {
  CookieAuditItem,
  DnsSummary,
  HygieneFileCheck,
  PassiveScanReport,
  SecurityFinding,
  SecurityHeaderCheck,
  TechFingerprint,
  TlsSummary,
} from '../src/types/security.ts';

const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const BLOCKED_HOST_SUFFIXES = ['.local', '.internal', '.localhost', '.home', '.arpa', '.lan'];
const BLOCKED_EXACT_HOSTS = new Set([
  'localhost',
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
]);

export function sanitizeDomainInput(rawInput: string): string {
  let cleaned = rawInput.trim().toLowerCase();
  if (cleaned.startsWith('https://')) {
    cleaned = cleaned.slice(8);
  } else if (cleaned.startsWith('http://')) {
    cleaned = cleaned.slice(7);
  }
  // Strip trailing slash only if there is no deeper path
  if (cleaned.endsWith('/')) {
    cleaned = cleaned.slice(0, -1);
  }

  if (
    !cleaned ||
    cleaned.length > 253 ||
    cleaned.includes('/') ||
    cleaned.includes(':') ||
    cleaned.includes('@') ||
    cleaned.includes('?') ||
    cleaned.includes('#') ||
    cleaned.includes(' ')
  ) {
    throw new Error('INVALID_DOMAIN');
  }

  if (net.isIP(cleaned) !== 0) {
    throw new Error('IP_DIRECT_NOT_ALLOWED');
  }

  if (
    BLOCKED_EXACT_HOSTS.has(cleaned) ||
    BLOCKED_HOST_SUFFIXES.some((suffix) => cleaned.endsWith(suffix))
  ) {
    throw new Error('BLOCKED_INTERNAL_HOST');
  }

  if (!DOMAIN_REGEX.test(cleaned)) {
    throw new Error('INVALID_DOMAIN');
  }

  return cleaned;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return -1;
  }
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidr4(ipInt: number, baseIp: string, maskBits: number): boolean {
  const baseInt = ipv4ToInt(baseIp);
  if (ipInt < 0 || baseInt < 0) return true;
  const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  const version = net.isIP(normalized);
  if (version === 4) {
    const ipInt = ipv4ToInt(normalized);
    if (ipInt < 0) return true;
    return (
      inCidr4(ipInt, '0.0.0.0', 8) ||
      inCidr4(ipInt, '10.0.0.0', 8) ||
      inCidr4(ipInt, '100.64.0.0', 10) ||
      inCidr4(ipInt, '127.0.0.0', 8) ||
      inCidr4(ipInt, '169.254.0.0', 16) ||
      inCidr4(ipInt, '172.16.0.0', 12) ||
      inCidr4(ipInt, '192.0.0.0', 24) ||
      inCidr4(ipInt, '192.0.2.0', 24) ||
      inCidr4(ipInt, '192.168.0.0', 16) ||
      inCidr4(ipInt, '198.18.0.0', 15) ||
      inCidr4(ipInt, '198.51.100.0', 24) ||
      inCidr4(ipInt, '203.0.113.0', 24) ||
      inCidr4(ipInt, '224.0.0.0', 4) ||
      inCidr4(ipInt, '240.0.0.0', 4)
    );
  }

  if (version === 6) {
    // Handle IPv4-mapped IPv6 addresses such as ::ffff:127.0.0.1 or ::ffff:7f00:1
    if (normalized.startsWith('::ffff:')) {
      const rest = normalized.slice(7);
      if (net.isIP(rest) === 4) {
        return isPrivateOrReservedIp(rest);
      }
      const hexParts = rest.split(':');
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0], 16);
        const lo = Number.parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const reconstructed = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrReservedIp(reconstructed);
        }
      }
      return true;
    }

    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('fe80:') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
      return true;
    }
    if (normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('ff')) {
      return true;
    }
    return false;
  }

  return true;
}

async function resolveAndValidateHost(hostname: string): Promise<string[]> {
  const safeHost = sanitizeDomainInput(hostname);
  const records = await dns.lookup(safeHost, { all: true, verbatim: true });
  if (!records || records.length === 0) {
    throw new Error('DNS_RESOLUTION_FAILED');
  }
  const ips: string[] = [];
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error('BLOCKED_PRIVATE_IP');
    }
    if (!ips.includes(rec.address)) {
      ips.push(rec.address);
    }
  }
  return ips;
}

async function inspectDns(domain: string, fallbackAddresses: string[]): Promise<DnsSummary> {
  const [aRes, aaaaRes, mxRes, nsRes, txtRes, dmarcRes] = await Promise.allSettled([
    dns.resolve4(domain),
    dns.resolve6(domain),
    dns.resolveMx(domain),
    dns.resolveNs(domain),
    dns.resolveTxt(domain),
    dns.resolveTxt(`_dmarc.${domain}`),
  ]);

  const a =
    aRes.status === 'fulfilled'
      ? aRes.value.filter((ip) => !isPrivateOrReservedIp(ip))
      : fallbackAddresses.filter((ip) => net.isIP(ip) === 4);
  const aaaa =
    aaaaRes.status === 'fulfilled'
      ? aaaaRes.value.filter((ip) => !isPrivateOrReservedIp(ip))
      : fallbackAddresses.filter((ip) => net.isIP(ip) === 6);
  const mx =
    mxRes.status === 'fulfilled'
      ? mxRes.value.sort((x, y) => x.priority - y.priority).slice(0, 6)
      : [];
  const ns = nsRes.status === 'fulfilled' ? nsRes.value.slice(0, 6) : [];
  const txtStrings =
    txtRes.status === 'fulfilled' ? txtRes.value.map((chunks) => chunks.join('')) : [];
  const spfRecord = txtStrings.find((t) => t.toLowerCase().startsWith('v=spf1')) ?? null;

  const dmarcStrings =
    dmarcRes.status === 'fulfilled' ? dmarcRes.value.map((chunks) => chunks.join('')) : [];
  const dmarcRecord = dmarcStrings.find((t) => t.toLowerCase().startsWith('v=dmarc1')) ?? null;

  let dnsProviderHint: string | null = null;
  const nsJoined = ns.join(' ').toLowerCase();
  if (nsJoined.includes('cloudflare')) dnsProviderHint = 'Cloudflare DNS';
  else if (nsJoined.includes('awsdns')) dnsProviderHint = 'AWS Route 53';
  else if (nsJoined.includes('googledomains') || nsJoined.includes('ns-cloud')) dnsProviderHint = 'Google Cloud DNS';
  else if (nsJoined.includes('azure-dns')) dnsProviderHint = 'Azure DNS';
  else if (nsJoined.includes('digitalocean')) dnsProviderHint = 'DigitalOcean DNS';

  return {
    a,
    aaaa,
    mx,
    ns,
    txtCount: txtStrings.length,
    spfPresent: Boolean(spfRecord),
    spfRecord,
    dmarcPresent: Boolean(dmarcRecord),
    dmarcRecord,
    dnsProviderHint,
  };
}

async function inspectTls(domain: string, targetIp: string): Promise<TlsSummary> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: TlsSummary) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };

    const socket = tls.connect(
      {
        host: targetIp,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        timeout: 5000,
      },
      () => {
        try {
          const protocol = socket.getProtocol() || null;
          const cipherInfo = socket.getCipher();
          const cert = socket.getPeerCertificate(false);

          let validFrom: string | null = null;
          let validTo: string | null = null;
          let daysRemaining: number | null = null;

          if (cert?.valid_from) {
            const parsedFrom = new Date(cert.valid_from);
            if (!Number.isNaN(parsedFrom.getTime())) validFrom = parsedFrom.toISOString();
          }
          if (cert?.valid_to) {
            const parsedTo = new Date(cert.valid_to);
            if (!Number.isNaN(parsedTo.getTime())) {
              validTo = parsedTo.toISOString();
              daysRemaining = Math.floor((parsedTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
            }
          }

          const sanRaw = cert?.subjectaltname ?? '';
          const sanCount = sanRaw ? sanRaw.split(',').length : 0;

          const firstStr = (val: string | string[] | undefined): string | null =>
            Array.isArray(val) ? (val[0] ?? null) : (val ?? null);

          const issuerStr = cert?.issuer
            ? [firstStr(cert.issuer.O), firstStr(cert.issuer.CN)].filter(Boolean).join(' · ') || null
            : null;

          const subjectCN = firstStr(cert?.subject?.CN);

          socket.end();
          finish({
            supported: true,
            protocol,
            cipher: cipherInfo?.name ?? null,
            authorized: socket.authorized,
            authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
            subjectCN,
            issuer: issuerStr,
            validFrom,
            validTo,
            daysRemaining,
            sanCount,
          });
        } catch {
          socket.destroy();
          finish({
            supported: false,
            protocol: null,
            cipher: null,
            authorized: false,
            authorizationError: 'TLS inspection failed',
            subjectCN: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            sanCount: 0,
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      finish({
        supported: false,
        protocol: null,
        cipher: null,
        authorized: false,
        authorizationError: 'TLS connection timed out',
        subjectCN: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        sanCount: 0,
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({
        supported: false,
        protocol: null,
        cipher: null,
        authorized: false,
        authorizationError: err.message || 'TLS connection failed',
        subjectCN: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        sanCount: 0,
      });
    });
  });
}

async function safeFetchWithRedirects(
  initialUrl: string,
  method: 'GET' | 'HEAD' = 'GET',
  maxBytes = 131072
): Promise<{
  status: number;
  finalUrl: string;
  headers: Headers;
  bodyText: string;
  redirectedToHttps: boolean;
}> {
  let currentUrl = initialUrl;
  let redirectedToHttps = false;

  for (let hop = 0; hop <= 3; hop++) {
    const parsed = new URL(currentUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('UNSUPPORTED_SCHEME');
    }
    await resolveAndValidateHost(parsed.hostname);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5500);

    try {
      const response = await fetch(currentUrl, {
        method,
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'PerimeterLens-PassiveAudit/1.0 (+defensive-posture-check)',
          Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8',
        },
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location) {
          return {
            status: response.status,
            finalUrl: currentUrl,
            headers: response.headers,
            bodyText: '',
            redirectedToHttps,
          };
        }
        const nextUrl = new URL(location, currentUrl);
        if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
          throw new Error('UNSAFE_REDIRECT_SCHEME');
        }
        if (parsed.protocol === 'http:' && nextUrl.protocol === 'https:') {
          redirectedToHttps = true;
        }
        await resolveAndValidateHost(nextUrl.hostname);
        currentUrl = nextUrl.toString();
        continue;
      }

      let bodyText = '';
      if (method === 'GET' && response.body) {
        const reader = response.body.getReader();
        const chunks: Uint8Array[] = [];
        let received = 0;
        while (received < maxBytes) {
          const { done, value } = await reader.read();
          if (done || !value) break;
          chunks.push(value);
          received += value.byteLength;
        }
        await reader.cancel().catch(() => {});
        const merged = new Uint8Array(Math.min(received, maxBytes));
        let offset = 0;
        for (const chunk of chunks) {
          const sliceLen = Math.min(chunk.byteLength, maxBytes - offset);
          if (sliceLen <= 0) break;
          merged.set(chunk.subarray(0, sliceLen), offset);
          offset += sliceLen;
        }
        bodyText = new TextDecoder('utf-8', { fatal: false }).decode(merged);
      }

      return {
        status: response.status,
        finalUrl: currentUrl,
        headers: response.headers,
        bodyText,
        redirectedToHttps,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error('TOO_MANY_REDIRECTS');
}

function parseCookies(headers: Headers): CookieAuditItem[] {
  const rawList: string[] =
    typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : headers.get('set-cookie')
        ? [headers.get('set-cookie') as string]
        : [];

  return rawList.slice(0, 12).map((cookieStr) => {
    const parts = cookieStr.split(';').map((p) => p.trim());
    const namePair = parts[0] || '';
    const eqIdx = namePair.indexOf('=');
    const name = eqIdx > 0 ? namePair.slice(0, eqIdx) : namePair || 'unknown';
    const lowerAttrs = parts.slice(1).map((a) => a.toLowerCase());
    const httpOnly = lowerAttrs.includes('httponly');
    const secure = lowerAttrs.includes('secure');
    const sameSiteAttr = parts.slice(1).find((a) => a.toLowerCase().startsWith('samesite='));
    const sameSite = sameSiteAttr ? sameSiteAttr.split('=')[1]?.trim() ?? null : null;
    return { name, httpOnly, secure, sameSite };
  });
}

function auditSecurityHeaders(headers: Headers): SecurityHeaderCheck[] {
  const hsts = headers.get('strict-transport-security');
  const csp = headers.get('content-security-policy');
  const xfo = headers.get('x-frame-options');
  const xcto = headers.get('x-content-type-options');
  const refPol = headers.get('referrer-policy');
  const permPol = headers.get('permissions-policy');

  const checks: SecurityHeaderCheck[] = [];

  // 1. HSTS
  if (!hsts) {
    checks.push({
      header: 'Strict-Transport-Security',
      label: 'HSTS (HTTPS Enforcement)',
      status: 'fail',
      value: null,
      recommendation: 'max-age=31536000; includeSubDomains',
      importance: 'High',
    });
  } else {
    const maxAgeMatch = /max-age=(\d+)/i.exec(hsts);
    const maxAge = maxAgeMatch ? Number.parseInt(maxAgeMatch[1], 10) : 0;
    checks.push({
      header: 'Strict-Transport-Security',
      label: 'HSTS (HTTPS Enforcement)',
      status: maxAge >= 15552000 ? 'pass' : 'warn',
      value: hsts,
      recommendation: 'max-age=31536000; includeSubDomains',
      importance: 'High',
    });
  }

  // 2. CSP
  if (!csp) {
    checks.push({
      header: 'Content-Security-Policy',
      label: 'CSP (XSS & Injection Guard)',
      status: 'fail',
      value: null,
      recommendation: "default-src 'self'; object-src 'none'; frame-ancestors 'self'",
      importance: 'High',
    });
  } else {
    const hasUnsafe = csp.includes("'unsafe-inline'") || csp.includes("'unsafe-eval'");
    checks.push({
      header: 'Content-Security-Policy',
      label: 'CSP (XSS & Injection Guard)',
      status: hasUnsafe ? 'warn' : 'pass',
      value: csp.length > 140 ? `${csp.slice(0, 140)}...` : csp,
      recommendation: "Avoid 'unsafe-inline'/'unsafe-eval'; use nonces or hashes",
      importance: 'High',
    });
  }

  // 3. X-Frame-Options
  const cspHasFrameAncestors = Boolean(csp && csp.toLowerCase().includes('frame-ancestors'));
  if (!xfo && !cspHasFrameAncestors) {
    checks.push({
      header: 'X-Frame-Options',
      label: 'Clickjacking Defense',
      status: 'fail',
      value: null,
      recommendation: 'SAMEORIGIN (or CSP frame-ancestors)',
      importance: 'Medium',
    });
  } else {
    checks.push({
      header: 'X-Frame-Options',
      label: 'Clickjacking Defense',
      status: 'pass',
      value: xfo || 'Covered via CSP frame-ancestors',
      recommendation: 'DENY or SAMEORIGIN',
      importance: 'Medium',
    });
  }

  // 4. X-Content-Type-Options
  checks.push({
    header: 'X-Content-Type-Options',
    label: 'MIME Sniffing Protection',
    status: xcto?.toLowerCase().includes('nosniff') ? 'pass' : 'fail',
    value: xcto,
    recommendation: 'nosniff',
    importance: 'Medium',
  });

  // 5. Referrer-Policy
  checks.push({
    header: 'Referrer-Policy',
    label: 'Referrer Privacy Control',
    status: refPol ? 'pass' : 'warn',
    value: refPol,
    recommendation: 'strict-origin-when-cross-origin',
    importance: 'Low',
  });

  // 6. Permissions-Policy
  checks.push({
    header: 'Permissions-Policy',
    label: 'Browser Feature Restriction',
    status: permPol ? 'pass' : 'warn',
    value: permPol ? (permPol.length > 100 ? `${permPol.slice(0, 100)}...` : permPol) : null,
    recommendation: 'camera=(), microphone=(), geolocation=()',
    importance: 'Low',
  });

  return checks;
}

function detectTechnology(headers: Headers, html: string, cookies: CookieAuditItem[]): TechFingerprint {
  const serverHeader = headers.get('server');
  const poweredByHeader = headers.get('x-powered-by') || headers.get('x-aspnet-version');
  const detectedStack: string[] = [];

  if (serverHeader) {
    const s = serverHeader.toLowerCase();
    if (s.includes('nginx')) detectedStack.push('Nginx');
    else if (s.includes('apache')) detectedStack.push('Apache HTTP Server');
    else if (s.includes('iis')) detectedStack.push('Microsoft IIS');
    else if (s.includes('litespeed')) detectedStack.push('LiteSpeed');
    else if (s.includes('caddy')) detectedStack.push('Caddy');
  }

  if (poweredByHeader) {
    const p = poweredByHeader.toLowerCase();
    if (p.includes('php')) detectedStack.push('PHP');
    if (p.includes('express')) detectedStack.push('Express.js');
    if (p.includes('asp.net')) detectedStack.push('ASP.NET');
    if (p.includes('next.js')) detectedStack.push('Next.js');
  }

  let cdnOrWaf: string | null = null;
  if (headers.get('cf-ray') || serverHeader?.toLowerCase().includes('cloudflare')) {
    cdnOrWaf = 'Cloudflare';
  } else if (headers.get('x-amz-cf-id')) {
    cdnOrWaf = 'Amazon CloudFront';
  } else if (headers.get('x-vercel-id')) {
    cdnOrWaf = 'Vercel Edge';
  } else if (headers.get('x-served-by')?.toLowerCase().includes('fastly')) {
    cdnOrWaf = 'Fastly';
  }

  const lowerHtml = html.toLowerCase();
  if (lowerHtml.includes('wp-content/') || lowerHtml.includes('name="generator" content="wordpress')) {
    detectedStack.push('WordPress');
  }
  if (lowerHtml.includes('/_next/static') && !detectedStack.includes('Next.js')) {
    detectedStack.push('Next.js');
  }
  if (lowerHtml.includes('/_nuxt/') || lowerHtml.includes('__nuxt')) {
    detectedStack.push('Nuxt');
  }
  if (cookies.some((c) => c.name.toLowerCase() === 'laravel_session' || c.name.toLowerCase() === 'xsrf-token')) {
    detectedStack.push('Laravel');
  }

  const versionLeakRegex = /\d+\.\d+/;
  const headerLeakage = Boolean(
    poweredByHeader || (serverHeader && versionLeakRegex.test(serverHeader))
  );

  return {
    serverHeader,
    poweredByHeader,
    detectedStack: Array.from(new Set(detectedStack)),
    cdnOrWaf,
    headerLeakage,
  };
}

async function checkPublicHygieneFiles(baseOrigin: string): Promise<HygieneFileCheck[]> {
  const targets = [
    {
      path: '/.well-known/security.txt',
      foundNote: 'RFC 9116 security contact policy published',
      missingNote: 'No security.txt disclosure contact published',
    },
    {
      path: '/robots.txt',
      foundNote: 'robots.txt accessible (verify no sensitive paths are advertised)',
      missingNote: 'robots.txt not found',
    },
    {
      path: '/sitemap.xml',
      foundNote: 'sitemap.xml accessible',
      missingNote: 'sitemap.xml not found',
    },
  ];

  const results = await Promise.all(
    targets.map(async (target): Promise<HygieneFileCheck> => {
      try {
        const res = await safeFetchWithRedirects(`${baseOrigin}${target.path}`, 'GET', 16384);
        const found = res.status >= 200 && res.status < 300 && res.bodyText.trim().length > 0;
        let note = found ? target.foundNote : target.missingNote;
        if (found && target.path === '/robots.txt') {
          const sensitiveHints = ['/admin', '/backup', '/.env', '/config', '/phpmyadmin'].filter((kw) =>
            res.bodyText.toLowerCase().includes(kw)
          );
          if (sensitiveHints.length > 0) {
            note = `robots.txt lists sensitive-looking paths (${sensitiveHints.join(', ')}) — ensure auth protects them`;
          }
        }
        return { path: target.path, found, statusCode: res.status, note };
      } catch {
        return { path: target.path, found: false, statusCode: null, note: target.missingNote };
      }
    })
  );

  return results;
}

export async function runPassiveExternalScan(rawDomain: string): Promise<PassiveScanReport> {
  const startTime = Date.now();
  const domain = sanitizeDomainInput(rawDomain);
  const resolvedIps = await resolveAndValidateHost(domain);
  const primaryIp = resolvedIps[0];

  const [dnsSummary, tlsSummary] = await Promise.all([
    inspectDns(domain, resolvedIps),
    inspectTls(domain, primaryIp),
  ]);

  let httpsReachable = false;
  let httpStatus: number | null = null;
  let finalUrl: string | null = null;
  let httpRedirectsToHttps = false;
  let responseHeaders = new Headers();
  let bodyText = '';

  // Check HTTP -> HTTPS redirect behavior first (single non-intrusive HEAD)
  try {
    const httpRes = await safeFetchWithRedirects(`http://${domain}/`, 'HEAD', 0);
    httpRedirectsToHttps = httpRes.redirectedToHttps || httpRes.finalUrl.startsWith('https://');
    if (!tlsSummary.supported) {
      httpStatus = httpRes.status;
      finalUrl = httpRes.finalUrl;
      responseHeaders = httpRes.headers;
    }
  } catch {
    // Port 80 might be closed (acceptable if 443 works)
  }

  if (tlsSummary.supported) {
    try {
      const httpsRes = await safeFetchWithRedirects(`https://${domain}/`, 'GET', 131072);
      httpsReachable = true;
      httpStatus = httpsRes.status;
      finalUrl = httpsRes.finalUrl;
      responseHeaders = httpsRes.headers;
      bodyText = httpsRes.bodyText;
    } catch {
      // HTTPS connection failed
    }
  } else {
    try {
      const httpGet = await safeFetchWithRedirects(`http://${domain}/`, 'GET', 131072);
      httpStatus = httpGet.status;
      finalUrl = httpGet.finalUrl;
      responseHeaders = httpGet.headers;
      bodyText = httpGet.bodyText;
    } catch {
      // HTTP unavailable
    }
  }

  const headerChecks = auditSecurityHeaders(responseHeaders);
  const cookies = parseCookies(responseHeaders);
  const fingerprint = detectTechnology(responseHeaders, bodyText, cookies);
  const baseOrigin = httpsReachable ? `https://${domain}` : `http://${domain}`;
  const hygieneFiles = httpStatus !== null ? await checkPublicHygieneFiles(baseOrigin) : [];

  // Build deterministic findings and score
  const findings: SecurityFinding[] = [];
  let score = 100;

  if (!tlsSummary.supported || !httpsReachable) {
    score -= 30;
    findings.push({
      id: 'tls-unavailable',
      severity: 'Critical',
      category: 'TLS / Encryption',
      titleTh: 'เว็บไซต์ไม่รองรับ HTTPS หรือเชื่อมต่อ TLS ไม่สำเร็จ',
      titleEn: 'HTTPS / TLS unavailable on port 443',
      evidence: tlsSummary.authorizationError || 'Port 443 did not complete TLS handshake',
      impactTh: 'ทราฟฟิกระหว่างผู้ใช้และเซิร์ฟเวอร์ไม่ถูกเข้ารหัส เสี่ยงต่อการดักจับข้อมูลและ Session Hijacking',
      impactEn: 'Traffic between clients and server is unencrypted, exposing credentials and sessions.',
      remediationTh: 'ติดตั้งใบรับรอง SSL/TLS (เช่น Let’s Encrypt) และเปิดให้บริการผ่านพอร์ต 443',
      remediationEn: 'Provision a valid TLS certificate and enable HTTPS on port 443.',
      configSnippet: `server {\n  listen 443 ssl http2;\n  ssl_certificate /etc/letsencrypt/live/${domain}/fullchain.pem;\n  ssl_certificate_key /etc/letsencrypt/live/${domain}/privkey.pem;\n}`,
    });
  } else {
    if (tlsSummary.protocol === 'TLSv1' || tlsSummary.protocol === 'TLSv1.1') {
      score -= 20;
      findings.push({
        id: 'tls-deprecated-protocol',
        severity: 'High',
        category: 'TLS / Encryption',
        titleTh: `ใช้โปรโตคอล TLS เวอร์ชันเก่า (${tlsSummary.protocol})`,
        titleEn: `Deprecated TLS protocol negotiated (${tlsSummary.protocol})`,
        evidence: `Negotiated ${tlsSummary.protocol} with ${tlsSummary.cipher ?? 'unknown cipher'}`,
        impactTh: 'TLS 1.0/1.1 มีช่องโหว่เชิงโครงสร้างและไม่ผ่านมาตรฐานความปลอดภัยสมัยใหม่',
        impactEn: 'TLS 1.0/1.1 suffer from known cryptographic weaknesses.',
        remediationTh: 'ปิด TLSv1 และ TLSv1.1 ให้รองรับเฉพาะ TLSv1.2 และ TLSv1.3',
        remediationEn: 'Disable TLSv1/1.1 and restrict ssl_protocols to TLSv1.2 and TLSv1.3.',
        configSnippet: 'ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers on;',
      });
    }

    if (!tlsSummary.authorized) {
      score -= 18;
      findings.push({
        id: 'tls-untrusted-cert',
        severity: 'High',
        category: 'TLS / Certificate',
        titleTh: 'ใบรับรอง SSL/TLS ไม่ผ่านการตรวจสอบความน่าเชื่อถือ',
        titleEn: 'TLS certificate failed trust verification',
        evidence: tlsSummary.authorizationError || 'Untrusted or hostname-mismatched certificate',
        impactTh: 'เบราว์เซอร์จะแจ้งเตือนไม่ปลอดภัย และไม่สามารถยืนยันตัวตนเซิร์ฟเวอร์ที่แท้จริงได้',
        impactEn: 'Clients cannot verify server identity and browsers display security warnings.',
        remediationTh: 'ตรวจสอบ Chain ของ Certificate และให้แน่ใจว่า SAN ครอบคลุมชื่อโดเมนที่ใช้งานจริง',
        remediationEn: 'Ensure full certificate chain is served and SAN covers the target hostname.',
      });
    }

    if (tlsSummary.daysRemaining !== null && tlsSummary.daysRemaining < 0) {
      score -= 25;
      findings.push({
        id: 'tls-expired',
        severity: 'Critical',
        category: 'TLS / Certificate',
        titleTh: 'ใบรับรอง SSL/TLS หมดอายุแล้ว',
        titleEn: 'TLS certificate is expired',
        evidence: `Expired on ${tlsSummary.validTo}`,
        impactTh: 'ผู้ใช้งานไม่สามารถเข้าเว็บไซต์ได้ตามปกติและสูญเสียความน่าเชื่อถือ',
        impactEn: 'Browsers block access and traffic integrity cannot be guaranteed.',
        remediationTh: 'ต่ออายุใบรับรองทันทีและตั้งค่า Auto-Renew (เช่น certbot renew)',
        remediationEn: 'Renew the certificate immediately and automate renewal.',
      });
    } else if (tlsSummary.daysRemaining !== null && tlsSummary.daysRemaining <= 21) {
      score -= 8;
      findings.push({
        id: 'tls-expiring-soon',
        severity: 'Medium',
        category: 'TLS / Certificate',
        titleTh: `ใบรับรอง SSL/TLS ใกล้หมดอายุ (เหลือ ${tlsSummary.daysRemaining} วัน)`,
        titleEn: `TLS certificate expiring soon (${tlsSummary.daysRemaining} days left)`,
        evidence: `Valid until ${tlsSummary.validTo}`,
        impactTh: 'หากไม่ต่ออายุทันเวลา เว็บไซต์จะหยุดให้บริการ HTTPS',
        impactEn: 'Service outage occurs once the certificate passes expiration.',
        remediationTh: 'ตรวจสอบระบบต่ออายุอัตโนมัติ (Certbot / ACME) ให้ทำงานปกติ',
        remediationEn: 'Verify ACME / Certbot auto-renewal cron or systemd timer.',
      });
    }

    if (!httpRedirectsToHttps) {
      score -= 8;
      findings.push({
        id: 'http-no-redirect',
        severity: 'Medium',
        category: 'Transport Security',
        titleTh: 'HTTP พอร์ต 80 ไม่ Redirect ไปยัง HTTPS โดยอัตโนมัติ',
        titleEn: 'HTTP does not redirect automatically to HTTPS',
        evidence: 'HEAD http:// request did not redirect to https://',
        impactTh: 'ผู้ใช้ที่พิมพ์ URL โดยไม่ระบุ https:// อาจเชื่อมต่อแบบไม่เข้ารหัสใน Request แรก',
        impactEn: 'Users visiting plain http:// may transmit initial requests in cleartext.',
        remediationTh: 'ตั้งค่า 301 Redirect จากพอร์ต 80 ไปยัง https:// เสมอ',
        remediationEn: 'Add a permanent 301 redirect from port 80 to HTTPS.',
        configSnippet: 'server {\n  listen 80;\n  return 301 https://$host$request_uri;\n}',
      });
    }
  }

  for (const h of headerChecks) {
    if (h.status === 'fail') {
      const deduction = h.importance === 'High' ? 10 : 6;
      score -= deduction;
      findings.push({
        id: `header-missing-${h.header.toLowerCase()}`,
        severity: h.importance === 'High' ? 'Medium' : 'Low',
        category: 'Security Headers',
        titleTh: `ไม่พบ Security Header: ${h.header}`,
        titleEn: `Missing security header: ${h.header}`,
        evidence: `${h.header} header absent in HTTP response`,
        impactTh: `ลดการป้องกันระดับเบราว์เซอร์ (${h.label})`,
        impactEn: `Reduces browser-level defense (${h.label}).`,
        remediationTh: `เพิ่ม Header ${h.header}: ${h.recommendation} ที่ Web Server หรือ Middleware`,
        remediationEn: `Configure ${h.header}: ${h.recommendation} on your web server or reverse proxy.`,
        configSnippet: `add_header ${h.header} "${h.recommendation}" always;`,
      });
    } else if (h.status === 'warn') {
      score -= 3;
      findings.push({
        id: `header-weak-${h.header.toLowerCase()}`,
        severity: 'Low',
        category: 'Security Headers',
        titleTh: `Security Header ${h.header} ยังตั้งค่าไม่รัดกุม`,
        titleEn: `Security header ${h.header} needs hardening`,
        evidence: h.value ? `Observed: ${h.value}` : 'Header not configured',
        impactTh: 'การป้องกันระดับเบราว์เซอร์อาจไม่ครอบคลุมทุกกรณี',
        impactEn: 'Browser hardening policy may allow unsafe fallbacks.',
        remediationTh: `ปรับปรุงค่าเป็น ${h.recommendation}`,
        remediationEn: `Harden configuration to ${h.recommendation}.`,
      });
    }
  }

  if (fingerprint.headerLeakage) {
    score -= 5;
    findings.push({
      id: 'server-header-leakage',
      severity: 'Low',
      category: 'Fingerprinting',
      titleTh: 'HTTP Header เปิดเผยข้อมูลเวอร์ชันซอฟต์แวร์เซิร์ฟเวอร์',
      titleEn: 'HTTP headers disclose server or runtime version',
      evidence: [
        fingerprint.serverHeader ? `Server: ${fingerprint.serverHeader}` : null,
        fingerprint.poweredByHeader ? `X-Powered-By: ${fingerprint.poweredByHeader}` : null,
      ]
        .filter(Boolean)
        .join(' | '),
      impactTh: 'ผู้โจมตีสามารถระบุเวอร์ชันซอฟต์แวร์เพื่อค้นหา CVE ที่เกี่ยวข้องได้ง่ายขึ้น',
      impactEn: 'Exposes software stack versions, aiding targeted CVE reconnaissance.',
      remediationTh: 'ปิด server_tokens ใน Nginx หรือตั้ง expose_php = Off และลบ X-Powered-By',
      remediationEn: 'Disable server_tokens in Nginx, expose_php = Off, and strip X-Powered-By.',
      configSnippet: 'server_tokens off;\nproxy_hide_header X-Powered-By;',
    });
  }

  if (!dnsSummary.spfPresent || !dnsSummary.dmarcPresent) {
    score -= 6;
    findings.push({
      id: 'dns-email-posture',
      severity: 'Medium',
      category: 'DNS & Email Security',
      titleTh: 'ขาดการตั้งค่า DNS ป้องกันการปลอมแปลงอีเมล (SPF / DMARC)',
      titleEn: 'Missing SPF and/or DMARC DNS anti-spoofing records',
      evidence: `SPF: ${dnsSummary.spfPresent ? 'Found' : 'Missing'} · DMARC: ${dnsSummary.dmarcPresent ? 'Found' : 'Missing'}`,
      impactTh: 'โดเมนอาจถูกนำไปใช้ปลอมแปลงผู้ส่งอีเมล (Email Spoofing / Phishing)',
      impactEn: 'Domain is more susceptible to email spoofing and phishing impersonation.',
      remediationTh: 'เพิ่ม TXT Record สำหรับ SPF และ _dmarc TXT Record พร้อมนโยบาย p=quarantine หรือ p=reject',
      remediationEn: 'Publish SPF and _dmarc TXT records with at least p=quarantine.',
      configSnippet: `_dmarc.${domain}. IN TXT "v=DMARC1; p=quarantine; rua=mailto:security@${domain}"`,
    });
  }

  const weakCookies = cookies.filter((c) => !c.httpOnly || !c.secure);
  if (weakCookies.length > 0) {
    score -= 6;
    findings.push({
      id: 'cookie-flags',
      severity: 'Medium',
      category: 'Session Security',
      titleTh: `พบ Cookie ${weakCookies.length} รายการที่ขาด Flag HttpOnly หรือ Secure`,
      titleEn: `${weakCookies.length} cookie(s) missing HttpOnly or Secure attributes`,
      evidence: weakCookies.map((c) => `${c.name} (HttpOnly=${c.httpOnly}, Secure=${c.secure})`).join(', '),
      impactTh: 'เสี่ยงต่อการถูกเข้าถึง Cookie ผ่าน JavaScript (กรณีเกิด XSS) หรือส่งผ่าน HTTP ที่ไม่เข้ารหัส',
      impactEn: 'Cookies without HttpOnly/Secure are exposed to script access or cleartext transport.',
      remediationTh: 'ตั้งค่า SESSION_SECURE_COOKIE=true และ HttpOnly + SameSite=Lax/Strict ในกรอบงาน',
      remediationEn: 'Set HttpOnly, Secure, and SameSite attributes on all session cookies.',
    });
  }

  score = Math.max(0, Math.min(100, score));
  const grade: PassiveScanReport['grade'] =
    score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    id: crypto.randomUUID(),
    domain,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startTime,
    score,
    grade,
    httpStatus,
    httpsReachable,
    httpRedirectsToHttps,
    finalUrl,
    dns: dnsSummary,
    tls: tlsSummary,
    headers: headerChecks,
    cookies,
    hygieneFiles,
    fingerprint,
    findings,
  };
}
