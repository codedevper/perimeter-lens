import { useState, type FormEvent } from 'react';
import {
  Check,
  Copy,
  Globe,
  Lock,
  Search,
  Server,
  ShieldCheck,
  AlertTriangle,
  FileText,
  ArrowRight,
} from 'lucide-react';
import type { Language, PassiveScanReport, Severity } from '../types/security.ts';
import { HeaderStatusIndicator, SeverityIndicator } from './StatusIndicators.tsx';

interface ScannerViewProps {
  lang: Language;
  report: PassiveScanReport | null;
  loading: boolean;
  error: string | null;
  onRunScan: (domain: string, authorized: boolean) => Promise<void>;
  onNavigateReport: () => void;
}

const PRESET_DOMAINS = ['example.com', 'iana.org', 'mozilla.org'];

export function ScannerView({
  lang,
  report,
  loading,
  error,
  onRunScan,
  onNavigateReport,
}: ScannerViewProps) {
  const [domainInput, setDomainInput] = useState(report?.domain || 'example.com');
  const [authorized, setAuthorized] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim() || !authorized || loading) return;
    await onRunScan(domainInput.trim(), authorized);
  };

  const handleCopySnippet = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Clipboard fallback ignored
    }
  };

  const filteredFindings =
    report?.findings.filter((f) => severityFilter === 'ALL' || f.severity === severityFilter) ?? [];

  const passedHeadersCount = report?.headers.filter((h) => h.status === 'pass').length ?? 0;

  return (
    <div className="space-y-8">
      {/* Target Input & Authorization Gate */}
      <section className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl space-y-1.5">
            <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              {lang === 'th'
                ? 'การตรวจสอบความปลอดภัยจากขอบเขตภายนอก (External Passive Scan)'
                : 'External Passive Security Posture Scan'}
            </h1>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              {lang === 'th'
                ? 'จำลองมุมมองจากอินเทอร์เน็ตโดยไม่ต้องเข้า Server: ตรวจสอบ DNS (SPF/DMARC), ใบรับรอง SSL/TLS, HTTP Security Headers, การเปิดเผยเวอร์ชันซอฟต์แวร์ และไฟล์สุขอนามัยสาธารณะแบบไม่รบกวนระบบ'
                : 'Non-intrusive perimeter inspection without SSH or agent access: audits DNS (SPF/DMARC), TLS certificates, OWASP security headers, server version leakage, and public hygiene files.'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span>{lang === 'th' ? 'ตัวอย่างโดเมนทดสอบ:' : 'Sample targets:'}</span>
            {PRESET_DOMAINS.map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => setDomainInput(preset)}
                className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-xs text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700 whitespace-nowrap shrink-0"
              >
                {preset}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Globe
                className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                type="text"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="example.com"
                aria-label={lang === 'th' ? 'ชื่อโดเมนเป้าหมาย' : 'Target domain'}
                className="h-11 w-full rounded-lg border border-slate-300 bg-white pr-4 pl-10 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:ring-2 focus:ring-blue-600/20 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={!authorized || loading || !domainInput.trim()}
              className="inline-flex h-11 items-center justify-center gap-2 rounded-lg bg-blue-600 px-6 text-sm font-semibold text-white transition-colors hover:bg-blue-700 disabled:cursor-not-allowed disabled:bg-slate-300 disabled:text-slate-500 dark:disabled:bg-slate-800 dark:disabled:text-slate-500 whitespace-nowrap shrink-0"
            >
              <Search className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>
                {loading
                  ? lang === 'th'
                    ? 'กำลังตรวจสอบ...'
                    : 'Inspecting...'
                  : lang === 'th'
                    ? 'เริ่มตรวจสอบเชิงรับ'
                    : 'Run Passive Audit'}
              </span>
            </button>
          </div>

          <label className="flex cursor-pointer items-start gap-2.5 text-xs text-slate-600 dark:text-slate-400">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600 dark:border-slate-700 dark:bg-slate-950"
            />
            <span>
              {lang === 'th'
                ? 'ยืนยันว่าฉันเป็นเจ้าของโดเมนนี้ หรือได้รับอนุญาตเป็นลายลักษณ์อักษรให้ตรวจสอบความปลอดภัยจากภายนอก (ระบบจะตรวจสอบเฉพาะ DNS, TLS และ HTTP Header สาธารณะแบบไม่โจมตีระบบ)'
                : 'I confirm I own this domain or hold explicit authorization to perform an external security posture check (passive DNS, TLS, and public header inspection only).'}
            </span>
          </label>
        </form>

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}
      </section>

      {/* Loading Skeleton */}
      {loading && (
        <section className="space-y-6" aria-busy="true">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[1, 2, 3, 4].map((n) => (
              <div
                key={n}
                className="h-24 animate-pulse rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
              />
            ))}
          </div>
          <div className="h-64 animate-pulse rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
        </section>
      )}

      {/* Empty State */}
      {!loading && !report && (
        <section className="rounded-lg border border-slate-200 bg-white p-10 text-center dark:border-slate-800 dark:bg-slate-900">
          <ShieldCheck className="mx-auto h-10 w-10 text-slate-400" aria-hidden="true" />
          <h2 className="mt-4 text-base font-semibold text-slate-900 dark:text-slate-100">
            {lang === 'th' ? 'ยังไม่มีผลการตรวจสอบในเซสชันนี้' : 'No external posture scan run yet'}
          </h2>
          <p className="mx-auto mt-1.5 max-w-md text-sm text-slate-600 dark:text-slate-400">
            {lang === 'th'
              ? 'กรอกชื่อโดเมนที่ได้รับอนุญาตด้านบนและติ๊กยืนยันสิทธิ์ เพื่อเริ่มวิเคราะห์ DNS, SSL/TLS, Security Headers และแนวทางการแก้ไขทันที'
              : 'Enter an authorized domain above and confirm authorization to inspect DNS, TLS certificates, security headers, and remediation steps.'}
          </p>
        </section>
      )}

      {/* Populated Report */}
      {!loading && report && (
        <>
          {/* 4-Column KPI Strip */}
          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {lang === 'th' ? 'คะแนนความปลอดภัยเชิงรับ' : 'Passive Posture Score'}
              </div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="font-mono text-2xl font-bold text-slate-900 tabular-nums dark:text-slate-100">
                  {report.score}/100
                </span>
                <span
                  className={`font-mono text-sm font-semibold ${
                    report.grade === 'A' || report.grade === 'B'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : report.grade === 'C'
                        ? 'text-amber-700 dark:text-amber-400'
                        : 'text-red-700 dark:text-red-400'
                  }`}
                >
                  Grade {report.grade}
                </span>
              </div>
              <div className="mt-1.5 text-xs text-slate-500 tabular-nums dark:text-slate-400">
                {report.domain} · {report.durationMs} ms
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {lang === 'th' ? 'สถานะ SSL/TLS และวันหมดอายุ' : 'TLS Protocol & Cert Validity'}
              </div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="font-mono text-2xl font-bold text-slate-900 tabular-nums dark:text-slate-100">
                  {report.tls.supported ? report.tls.protocol || 'TLS' : 'No TLS'}
                </span>
                <span className="font-mono text-xs text-slate-600 tabular-nums dark:text-slate-300">
                  {report.tls.daysRemaining !== null
                    ? `${report.tls.daysRemaining}d left`
                    : '—'}
                </span>
              </div>
              <div className="mt-1.5 truncate text-xs text-slate-500 dark:text-slate-400">
                {report.tls.issuer || report.tls.authorizationError || 'Unavailable'}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {lang === 'th' ? 'Security Headers ที่ผ่านเกณฑ์' : 'Security Headers Passed'}
              </div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="font-mono text-2xl font-bold text-slate-900 tabular-nums dark:text-slate-100">
                  {passedHeadersCount}/{report.headers.length}
                </span>
                <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                  HTTP {report.httpStatus ?? '—'}
                </span>
              </div>
              <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                {report.httpRedirectsToHttps
                  ? lang === 'th'
                    ? 'HTTP Redirect ไป HTTPS อัตโนมัติ'
                    : 'HTTP redirects to HTTPS'
                  : lang === 'th'
                    ? 'ไม่พบ HTTP -> HTTPS Redirect'
                    : 'No HTTP -> HTTPS redirect'}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {lang === 'th' ? 'ประเด็นที่ควรปรับปรุง' : 'Findings Identified'}
              </div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="font-mono text-2xl font-bold text-slate-900 tabular-nums dark:text-slate-100">
                  {report.findings.length}
                </span>
                <button
                  type="button"
                  onClick={onNavigateReport}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-blue-600 hover:text-blue-700 dark:text-blue-400 whitespace-nowrap shrink-0"
                >
                  <span>{lang === 'th' ? 'ดูรายงานสรุป' : 'Full Report'}</span>
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
              <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                {lang === 'th'
                  ? `DNS SPF: ${report.dns.spfPresent ? 'มี' : 'ขาด'} · DMARC: ${report.dns.dmarcPresent ? 'มี' : 'ขาด'}`
                  : `SPF: ${report.dns.spfPresent ? 'Yes' : 'No'} · DMARC: ${report.dns.dmarcPresent ? 'Yes' : 'No'}`}
              </div>
            </div>
          </section>

          {/* DNS & TLS / Tech Fingerprinting Two-Column Split */}
          <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* DNS & Email Security */}
            <div className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
              <div className="flex items-center justify-between border-b border-slate-100 pb-4 dark:border-slate-800">
                <div className="flex items-center gap-2">
                  <Globe className="h-4 w-4 text-slate-500" aria-hidden="true" />
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {lang === 'th' ? 'DNS Enumeration และความปลอดภัยอีเมล' : 'DNS & Email Anti-Spoofing'}
                  </h2>
                </div>
                {report.dns.dnsProviderHint && (
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    {report.dns.dnsProviderHint}
                  </span>
                )}
              </div>

              <dl className="mt-4 divide-y divide-slate-100 text-sm dark:divide-slate-800">
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">IPv4 (A Records)</dt>
                  <dd className="font-mono text-xs text-slate-900 tabular-nums dark:text-slate-100">
                    {report.dns.a.length > 0 ? report.dns.a.join(', ') : 'None'}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">IPv6 (AAAA Records)</dt>
                  <dd className="font-mono text-xs text-slate-900 tabular-nums dark:text-slate-100">
                    {report.dns.aaaa.length > 0 ? report.dns.aaaa.join(', ') : 'Not configured'}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">Nameservers (NS)</dt>
                  <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 sm:text-right">
                    {report.dns.ns.length > 0 ? report.dns.ns.slice(0, 2).join(', ') : 'None'}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">Mail Exchange (MX)</dt>
                  <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 sm:text-right">
                    {report.dns.mx.length > 0
                      ? report.dns.mx.slice(0, 2).map((m) => `${m.priority} ${m.exchange}`).join(' · ')
                      : 'None'}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">SPF Record</dt>
                  <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 sm:max-w-xs sm:truncate sm:text-right">
                    {report.dns.spfRecord || (lang === 'th' ? 'ไม่พบ SPF' : 'Missing SPF')}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">DMARC Record</dt>
                  <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 sm:max-w-xs sm:truncate sm:text-right">
                    {report.dns.dmarcRecord || (lang === 'th' ? 'ไม่พบ DMARC' : 'Missing DMARC')}
                  </dd>
                </div>
              </dl>
            </div>

            {/* TLS & Fingerprinting */}
            <div className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
              <div className="flex items-center justify-between border-b border-slate-100 pb-4 dark:border-slate-800">
                <div className="flex items-center gap-2">
                  <Server className="h-4 w-4 text-slate-500" aria-hidden="true" />
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {lang === 'th' ? 'Web Server Fingerprinting และ SSL/TLS' : 'Server Fingerprinting & TLS'}
                  </h2>
                </div>
                {report.fingerprint.cdnOrWaf && (
                  <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                    CDN/WAF: {report.fingerprint.cdnOrWaf}
                  </span>
                )}
              </div>

              <dl className="mt-4 divide-y divide-slate-100 text-sm dark:divide-slate-800">
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">Cipher Suite</dt>
                  <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">
                    {report.tls.cipher || 'Unavailable'}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">Certificate Subject / SANs</dt>
                  <dd className="font-mono text-xs text-slate-900 tabular-nums dark:text-slate-100">
                    {report.tls.subjectCN ? `${report.tls.subjectCN} (${report.tls.sanCount} SANs)` : '—'}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">Server Header</dt>
                  <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">
                    {report.fingerprint.serverHeader || (lang === 'th' ? 'ไม่เปิดเผย' : 'Hidden / Not sent')}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">X-Powered-By</dt>
                  <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">
                    {report.fingerprint.poweredByHeader || (lang === 'th' ? 'ไม่เปิดเผย' : 'Hidden / Not sent')}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {lang === 'th' ? 'เทคโนโลยีที่ตรวจพบ' : 'Detected Stack'}
                  </dt>
                  <dd className="text-xs text-slate-900 dark:text-slate-100">
                    {report.fingerprint.detectedStack.length > 0
                      ? report.fingerprint.detectedStack.join(' · ')
                      : lang === 'th'
                        ? 'ไม่เปิดเผยใน Header/Meta'
                        : 'Not advertised'}
                  </dd>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:justify-between">
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {lang === 'th' ? 'ไฟล์สุขอนามัยสาธารณะ' : 'Public Hygiene Files'}
                  </dt>
                  <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 sm:text-right">
                    {report.hygieneFiles
                      .map((f) => `${f.path.replace('/.well-known/', '')}: ${f.found ? '200' : f.statusCode ?? 'No'}`)
                      .join(' · ')}
                  </dd>
                </div>
              </dl>
            </div>
          </section>

          {/* Security Headers Table */}
          <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Lock className="h-4 w-4 text-slate-500" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'th' ? 'ตารางตรวจสอบ HTTP Security Headers' : 'HTTP Security Headers Matrix'}
                </h2>
              </div>
              <span className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
                {passedHeadersCount} / {report.headers.length} {lang === 'th' ? 'ผ่านเกณฑ์' : 'Passed'}
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/50 dark:text-slate-400">
                    <th className="px-6 py-3">Header</th>
                    <th className="px-4 py-3">{lang === 'th' ? 'สถานะ' : 'Status'}</th>
                    <th className="px-4 py-3">{lang === 'th' ? 'ค่าที่ตรวจพบ' : 'Observed Value'}</th>
                    <th className="px-6 py-3">{lang === 'th' ? 'ค่าแนะนำ' : 'Recommended'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {report.headers.map((h) => (
                    <tr key={h.header} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="px-6 py-3.5 align-top">
                        <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {h.header}
                        </div>
                        <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{h.label}</div>
                      </td>
                      <td className="px-4 py-3.5 align-top">
                        <HeaderStatusIndicator status={h.status} lang={lang} />
                      </td>
                      <td className="px-4 py-3.5 align-top font-mono text-xs text-slate-700 dark:text-slate-300">
                        {h.value || <span className="text-slate-400">—</span>}
                      </td>
                      <td className="px-6 py-3.5 align-top font-mono text-xs text-slate-600 dark:text-slate-400">
                        {h.recommendation}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Cookies Audit (if present) */}
          {report.cookies.length > 0 && (
            <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
              <div className="border-b border-slate-200 px-6 py-4 dark:border-slate-800">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'th' ? 'การตั้งค่าความปลอดภัยของ Cookies' : 'Set-Cookie Security Flags'}
                </h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/50 dark:text-slate-400">
                      <th className="px-6 py-3">Cookie Name</th>
                      <th className="px-4 py-3">HttpOnly</th>
                      <th className="px-4 py-3">Secure</th>
                      <th className="px-6 py-3">SameSite</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {report.cookies.map((c) => (
                      <tr key={c.name}>
                        <td className="px-6 py-3 font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                          {c.name}
                        </td>
                        <td className="px-4 py-3 text-xs">
                          <span className={c.httpOnly ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400'}>
                            {c.httpOnly ? 'Yes' : 'No'}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-xs">
                          <span className={c.secure ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400'}>
                            {c.secure ? 'Yes' : 'No'}
                          </span>
                        </td>
                        <td className="px-6 py-3 font-mono text-xs text-slate-600 dark:text-slate-400">
                          {c.sameSite || 'Unset'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* Findings & Remediation */}
          <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-col gap-3 border-b border-slate-200 px-6 py-4 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800">
              <div className="flex items-center gap-2">
                <FileText className="h-4 w-4 text-slate-500" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'th'
                    ? 'รายการประเด็นความเสี่ยงและวิธีแก้ไข (Findings & Remediation)'
                    : 'Findings & Remediation Guidance'}
                </h2>
              </div>

              <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-800">
                {(['ALL', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setSeverityFilter(sev)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      severityFilter === sev
                        ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                    }`}
                  >
                    {sev === 'ALL' ? (lang === 'th' ? 'ทั้งหมด' : 'All') : sev}
                  </button>
                ))}
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                {lang === 'th'
                  ? 'ไม่พบประเด็นความเสี่ยงในตัวกรองที่เลือก'
                  : 'No findings match the selected severity filter.'}
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredFindings.map((f) => (
                  <article key={f.id} className="p-6 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-3">
                        <SeverityIndicator severity={f.severity} />
                        <span className="text-xs text-slate-400" aria-hidden="true">·</span>
                        <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                          {f.category}
                        </span>
                      </div>
                    </div>

                    <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                      {lang === 'th' ? f.titleTh : f.titleEn}
                    </h3>

                    <div className="grid grid-cols-1 gap-4 text-sm lg:grid-cols-2">
                      <div className="space-y-1">
                        <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                          {lang === 'th' ? 'หลักฐานที่ตรวจพบ (Evidence)' : 'Evidence'}
                        </div>
                        <p className="font-mono text-xs text-slate-700 break-all dark:text-slate-300">
                          {f.evidence}
                        </p>
                        <div className="pt-2 text-xs font-medium text-slate-500 dark:text-slate-400">
                          {lang === 'th' ? 'ผลกระทบ (Impact)' : 'Impact'}
                        </div>
                        <p className="text-sm text-slate-600 dark:text-slate-300">
                          {lang === 'th' ? f.impactTh : f.impactEn}
                        </p>
                      </div>

                      <div className="space-y-2">
                        <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                          {lang === 'th' ? 'แนวทางการแก้ไข (Remediation)' : 'Remediation'}
                        </div>
                        <p className="text-sm text-slate-700 dark:text-slate-200">
                          {lang === 'th' ? f.remediationTh : f.remediationEn}
                        </p>
                        {f.configSnippet && (
                          <div className="relative rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                            <button
                              type="button"
                              onClick={() => handleCopySnippet(f.id, f.configSnippet!)}
                              className="absolute top-2 right-2 inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium text-slate-600 hover:bg-slate-200/70 dark:text-slate-400 dark:hover:bg-slate-800"
                            >
                              {copiedId === f.id ? (
                                <>
                                  <Check className="h-3.5 w-3.5 text-emerald-600" />
                                  <span>{lang === 'th' ? 'คัดลอกแล้ว' : 'Copied'}</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3.5 w-3.5" />
                                  <span>{lang === 'th' ? 'คัดลอก' : 'Copy'}</span>
                                </>
                              )}
                            </button>
                            <pre className="overflow-x-auto pr-16 font-mono text-xs text-slate-800 dark:text-slate-200">
                              {f.configSnippet}
                            </pre>
                          </div>
                        )}
                      </div>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
