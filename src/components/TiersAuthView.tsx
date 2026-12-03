import { KeyRound, Layers, Lock, Server } from 'lucide-react';
import type { AuthAccessCheck, CheckStatus, Language } from '../types/security.ts';
import { CheckStatusLabel } from './StatusIndicators.tsx';

interface TiersAuthViewProps {
  lang: Language;
  authMatrix: AuthAccessCheck[];
  onUpdateAuthCheck: (id: string, status: CheckStatus, notes?: string) => void;
}

const SENSITIVE_EXPOSURE_CONTROLS = [
  {
    item: '.env / .env.local',
    riskTh: 'รหัสผ่านฐานข้อมูล, APP_KEY และ API Secret รั่วไหลทั้งหมด',
    riskEn: 'Exposes database credentials, APP_KEY, and third-party API secrets.',
    nginxFix: 'location ~ /\\. { deny all; return 404; }',
  },
  {
    item: '.git/HEAD',
    riskTh: 'ผู้โจมตีอาจดาวน์โหลด Source Code และประวัติ Commit ทั้งระบบ',
    riskEn: 'May leak full application source code and git history.',
    nginxFix: 'location ~* /\\.git { deny all; return 404; }',
  },
  {
    item: 'composer.json / package.json',
    riskTh: 'เปิดเผยเวอร์ชัน Package ที่ใช้งาน ทำให้ง่ายต่อการจับคู่ CVE',
    riskEn: 'Discloses exact dependency versions for targeted CVE mapping.',
    nginxFix: 'location ~* /(composer|package)\\.(json|lock)$ { deny all; }',
  },
  {
    item: 'phpinfo() / Laravel Debug / Source Maps',
    riskTh: 'เปิดเผยตัวแปร Environment, Path ภายใน และโครงสร้างโค้ดฝั่ง Client/Server',
    riskEn: 'Exposes environment variables, internal server paths, and stack traces.',
    nginxFix: 'APP_DEBUG=false  # & disable .map files in production build',
  },
  {
    item: 'Database Backups (.sql, .zip, .bak)',
    riskTh: 'ข้อมูลลูกค้าและ Hash รหัสผ่านรั่วไหลทั้งก้อนหากเก็บไว้ใน Web Root',
    riskEn: 'Dumps entire customer database if stored inside public web root.',
    nginxFix: 'location ~* \\.(sql|bak|zip|tar\\.gz)$ { deny all; }',
  },
];

export function TiersAuthView({ lang, authMatrix, onUpdateAuthCheck }: TiersAuthViewProps) {
  return (
    <div className="space-y-8">
      {/* 3-Tier Security Assessment Model */}
      <section className="space-y-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {lang === 'th'
              ? 'สถาปัตยกรรมการตรวจสอบความปลอดภัย 3 ระดับ (3-Tier Assessment Model)'
              : '3-Tier Security Assessment Architecture'}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {lang === 'th'
              ? 'ออกแบบให้เริ่มตรวจสอบเว็บไซต์ WordPress, Laravel, Nuxt หรือ VPS ได้ทันทีโดยไม่ต้องขอรหัสผ่าน Server ตั้งแต่วันแรก'
              : 'Progressive security model covering External Perimeter, Authenticated Web Access, and Internal Server Hardening.'}
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-blue-700 dark:text-blue-400">Tier 1</span>
              <Layers className="h-4 w-4 text-slate-400" aria-hidden="true" />
            </div>
            <h2 className="mt-2 text-base font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'th' ? 'External Scan (ภายนอกระบบ)' : 'External Scan'}
            </h2>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              {lang === 'th'
                ? 'ไม่ต้องติดตั้ง Agent และไม่ต้องใช้สิทธิ์ SSH ตรวจสอบ DNS, Port ภายนอก, TLS/SSL, Security Headers และข้อมูลที่เปิดเผยต่ออินเทอร์เน็ต'
                : 'Zero agent and zero SSH required. Evaluates DNS, public ports, TLS certificates, security headers, and public exposure.'}
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-blue-700 dark:text-blue-400">Tier 2</span>
              <KeyRound className="h-4 w-4 text-slate-400" aria-hidden="true" />
            </div>
            <h2 className="mt-2 text-base font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'th' ? 'Authenticated Web Scan' : 'Authenticated Web Scan'}
            </h2>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              {lang === 'th'
                ? 'ใช้บัญชีทดสอบหลายระดับ (User A, User B, Admin) เพื่อตรวจสิทธิ์ API Authorization, IDOR, Session Lifecycle และ Business Logic'
                : 'Uses scoped test accounts across roles to verify API authorization, IDOR resistance, token expiry, and role isolation.'}
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-blue-700 dark:text-blue-400">Tier 3</span>
              <Server className="h-4 w-4 text-slate-400" aria-hidden="true" />
            </div>
            <h2 className="mt-2 text-base font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'th' ? 'Internal Server Audit' : 'Internal Server Audit'}
            </h2>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              {lang === 'th'
                ? 'ตรวจสอบภายในเมื่อได้รับอนุญาตผ่าน SSH: ตรวจสิทธิ์ไฟล์ .env, การตั้งค่า Firewall, Database Binding, OS Patch และบริการที่ฟังอยู่ภายใน'
                : 'Authorized SSH/agent audit covering OS patches, .env permissions, internal service bindings, and host firewall policies.'}
            </p>
          </div>
        </div>
      </section>

      {/* Authentication & Access Control Test Matrix */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-slate-500" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'th'
                ? 'ตารางตรวจสอบระบบยืนยันตัวตนและสิทธิ์การเข้าถึง (Tier 2 Auth & RBAC Matrix)'
                : 'Authentication & Access Control Verification Matrix (Tier 2)'}
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {lang === 'th'
              ? 'สำหรับ Laravel API, Nuxt/Nitro หรือระบบที่มีหลาย Role ควรทดสอบ API Endpoint โดยตรงเสมอแม้หน้าเว็บจะซ่อนปุ่มไว้แล้ว'
              : 'Essential for Laravel API and Nuxt/Nitro backends: verify enforcement at the API layer, not only in frontend routes.'}
          </p>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-slate-800">
          {authMatrix.map((item) => (
            <div key={item.id} className="p-6 space-y-3">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-semibold text-slate-700 dark:text-slate-300">{item.category}</span>
                    <span aria-hidden="true">·</span>
                    <span>Role: {item.targetRole}</span>
                  </div>
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    {lang === 'th' ? item.checkTh : item.checkEn}
                  </div>
                </div>
                <CheckStatusLabel status={item.status} lang={lang} />
              </div>

              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      { key: 'pending', th: 'รอตรวจ', en: 'Pending' },
                      { key: 'pass', th: 'ป้องกันแล้ว', en: 'Protected' },
                      { key: 'fail', th: 'พบช่องโหว่', en: 'Vulnerable' },
                      { key: 'na', th: 'ไม่เกี่ยวข้อง', en: 'N/A' },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.key}
                      type="button"
                      onClick={() => onUpdateAuthCheck(item.id, opt.key, item.notes)}
                      className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                        item.status === opt.key
                          ? 'border-slate-900 bg-slate-900 text-white dark:border-slate-100 dark:bg-slate-100 dark:text-slate-900'
                          : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:bg-slate-800'
                      }`}
                    >
                      {lang === 'th' ? opt.th : opt.en}
                    </button>
                  ))}
                </div>

                <input
                  type="text"
                  value={item.notes}
                  onChange={(e) => onUpdateAuthCheck(item.id, item.status, e.target.value)}
                  placeholder={lang === 'th' ? 'ระบุ Endpoint หรือหมายเหตุ...' : 'Endpoint or verification note...'}
                  aria-label={lang === 'th' ? 'หมายเหตุการตรวจสอบ' : 'Verification note'}
                  className="w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:bg-white focus:outline-none sm:max-w-xs dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Information Disclosure Hardening Reference */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            {lang === 'th'
              ? 'แนวทางป้องกัน Information Disclosure ใน Production'
              : 'Information Disclosure Hardening Reference'}
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/50 dark:text-slate-400">
                <th className="px-6 py-3">{lang === 'th' ? 'ไฟล์ / ข้อมูลสำคัญ' : 'Sensitive Artifact'}</th>
                <th className="px-4 py-3">{lang === 'th' ? 'ผลกระทบหากเปิดเผย' : 'Exposure Impact'}</th>
                <th className="px-6 py-3">{lang === 'th' ? 'การตั้งค่าป้องกัน (Nginx / Env)' : 'Defensive Rule'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {SENSITIVE_EXPOSURE_CONTROLS.map((row) => (
                <tr key={row.item}>
                  <td className="px-6 py-3.5 font-mono text-xs font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {row.item}
                  </td>
                  <td className="px-4 py-3.5 text-xs text-slate-600 dark:text-slate-300">
                    {lang === 'th' ? row.riskTh : row.riskEn}
                  </td>
                  <td className="px-6 py-3.5 font-mono text-xs text-slate-800 dark:text-slate-200">
                    {row.nginxFix}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
