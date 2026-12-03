import { useState } from 'react';
import { Network, Play, RotateCcw, Shield } from 'lucide-react';
import { PORT_RISK_MATRIX, SAMPLE_NMAP_OUTPUT } from '../data/securityKnowledge.ts';
import type { Language, ParsedPortEntry } from '../types/security.ts';
import { parseNmapTextOutput } from '../utils/nmapParser.ts';
import { SeverityIndicator } from './StatusIndicators.tsx';

interface SurfaceViewProps {
  lang: Language;
  parsedPorts: ParsedPortEntry[];
  onSetParsedPorts: (ports: ParsedPortEntry[]) => void;
}

export function SurfaceView({ lang, parsedPorts, onSetParsedPorts }: SurfaceViewProps) {
  const [nmapText, setNmapText] = useState('');
  const [riskFilter, setRiskFilter] = useState<'ALL' | 'Critical' | 'High' | 'Medium' | 'Low'>('ALL');

  const handleParse = () => {
    const parsed = parseNmapTextOutput(nmapText);
    onSetParsedPorts(parsed);
  };

  const handleLoadSample = () => {
    setNmapText(SAMPLE_NMAP_OUTPUT);
    onSetParsedPorts(parseNmapTextOutput(SAMPLE_NMAP_OUTPUT));
  };

  const handleClear = () => {
    setNmapText('');
    onSetParsedPorts([]);
  };

  const filteredMatrix = PORT_RISK_MATRIX.filter(
    (row) => riskFilter === 'ALL' || row.riskLevel === riskFilter
  );

  return (
    <div className="space-y-8">
      {/* Authorized Nmap Output Analyzer */}
      <section className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="max-w-2xl space-y-1">
            <div className="flex items-center gap-2">
              <Network className="h-4 w-4 text-slate-500" aria-hidden="true" />
              <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                {lang === 'th'
                  ? 'ตัววิเคราะห์ผลลัพธ์พอร์ตจาก Nmap (Authorized Nmap Parser)'
                  : 'Authorized Nmap Port & Service Analyzer'}
              </h1>
            </div>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              {lang === 'th'
                ? 'นำผลลัพธ์จากคำสั่ง nmap -Pn -sV บนเครื่องของคุณมาวางเพื่อประเมินความเสี่ยงของพอร์ตที่เปิดและรับแนวทางปิดกั้น Firewall โดยประมวลผลเฉพาะในเบราว์เซอร์'
                : 'Paste authorized nmap -sV terminal output to map exposed ports against risk profiles and firewall hardening rules locally in your browser.'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleLoadSample}
              className="rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 whitespace-nowrap shrink-0"
            >
              {lang === 'th' ? 'โหลดตัวอย่างผล Nmap' : 'Load Sample Output'}
            </button>
            <button
              type="button"
              onClick={handleClear}
              className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{lang === 'th' ? 'ล้างข้อมูล' : 'Clear'}</span>
            </button>
          </div>
        </div>

        <div className="mt-4 space-y-3">
          <textarea
            rows={6}
            value={nmapText}
            onChange={(e) => setNmapText(e.target.value)}
            placeholder={`PORT     STATE SERVICE  VERSION\n22/tcp   open  ssh      OpenSSH 8.9p1\n80/tcp   open  http     nginx 1.24.0\n443/tcp  open  ssl/http nginx 1.24.0`}
            className="w-full rounded-lg border border-slate-300 bg-slate-50 p-3.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:bg-white focus:ring-2 focus:ring-blue-600/20 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:focus:bg-slate-950"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {lang === 'th'
                ? 'แนะนำคำสั่ง: nmap -Pn -sV -T3 --top-ports 1000 your-domain.com'
                : 'Reference CLI: nmap -Pn -sV -T3 --top-ports 1000 your-domain.com'}
            </span>
            <button
              type="button"
              onClick={handleParse}
              disabled={!nmapText.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:bg-slate-300 disabled:text-slate-500 dark:disabled:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{lang === 'th' ? 'วิเคราะห์พอร์ต' : 'Analyze Ports'}</span>
            </button>
          </div>
        </div>

        {parsedPorts.length > 0 && (
          <div className="mt-6 overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/80 text-xs font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400">
                  <th className="px-4 py-3">Port</th>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3">Service / Version</th>
                  <th className="px-4 py-3">{lang === 'th' ? 'ความเสี่ยง' : 'Risk'}</th>
                  <th className="px-4 py-3">{lang === 'th' ? 'แนวทางป้องกัน' : 'Hardening Guidance'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {parsedPorts.map((entry) => (
                  <tr key={`${entry.port}-${entry.protocol}`}>
                    <td className="px-4 py-3 font-mono text-xs font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                      {entry.port}/{entry.protocol}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {entry.state}
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                        {entry.service}
                      </div>
                      <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {entry.version}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <SeverityIndicator severity={entry.riskLevel} />
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                      {lang === 'th' ? entry.guidanceTh : entry.guidanceEn}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Port & Service Risk Reference Matrix */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-6 py-4 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-slate-500" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'th'
                ? 'ตารางพอร์ตสำคัญที่ต้องตรวจสอบจากการสำรวจเครือข่าย'
                : 'Critical External Port & Service Exposure Matrix'}
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-800">
            {(['ALL', 'Critical', 'High', 'Medium', 'Low'] as const).map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => setRiskFilter(lvl)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  riskFilter === lvl
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                {lvl === 'ALL' ? (lang === 'th' ? 'ทั้งหมด' : 'All') : lvl}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/50 dark:text-slate-400">
                <th className="px-6 py-3">Port</th>
                <th className="px-4 py-3">{lang === 'th' ? 'บริการ' : 'Service'}</th>
                <th className="px-4 py-3">{lang === 'th' ? 'ความเสี่ยง' : 'Risk Level'}</th>
                <th className="px-4 py-3">{lang === 'th' ? 'สาเหตุความเสี่ยง' : 'Exposure Impact'}</th>
                <th className="px-6 py-3">{lang === 'th' ? 'มาตรการป้องกัน' : 'Hardening Control'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {filteredMatrix.map((row) => (
                <tr key={row.port} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="px-6 py-3.5 font-mono text-xs font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                    {row.port}/{row.protocol}
                  </td>
                  <td className="px-4 py-3.5 text-xs font-semibold text-slate-800 dark:text-slate-200 whitespace-nowrap">
                    {row.service}
                  </td>
                  <td className="px-4 py-3.5">
                    <SeverityIndicator severity={row.riskLevel} />
                  </td>
                  <td className="px-4 py-3.5 text-xs text-slate-600 dark:text-slate-300">
                    {lang === 'th' ? row.riskTh : row.riskEn}
                  </td>
                  <td className="px-6 py-3.5 text-xs text-slate-700 dark:text-slate-200">
                    {lang === 'th' ? row.hardeningTh : row.hardeningEn}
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
