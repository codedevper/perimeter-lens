import { Download, FileJson, History, Printer, Trash2 } from 'lucide-react';
import { WORKFLOW_STAGES } from '../data/securityKnowledge.ts';
import type {
  AuthAccessCheck,
  CheckStatus,
  Language,
  ParsedPortEntry,
  PassiveScanReport,
} from '../types/security.ts';
import { buildMarkdownReport } from '../utils/reportExporter.ts';
import { SeverityIndicator } from './StatusIndicators.tsx';

interface ReportViewProps {
  lang: Language;
  activeReport: PassiveScanReport | null;
  history: PassiveScanReport[];
  workflowState: Record<string, CheckStatus>;
  workflowNotes: Record<string, string>;
  parsedPorts: ParsedPortEntry[];
  authMatrix: AuthAccessCheck[];
  onSelectHistory: (report: PassiveScanReport) => void;
  onClearHistory: () => void;
}

export function ReportView({
  lang,
  activeReport,
  history,
  workflowState,
  workflowNotes,
  parsedPorts,
  authMatrix,
  onSelectHistory,
  onClearHistory,
}: ReportViewProps) {
  const workflowTotal = WORKFLOW_STAGES.reduce((acc, s) => acc + s.checks.length, 0);
  const workflowDone = WORKFLOW_STAGES.reduce(
    (acc, s) =>
      acc +
      s.checks.filter((c) => workflowState[c.id] && workflowState[c.id] !== 'pending').length,
    0
  );
  const workflowRisks = WORKFLOW_STAGES.reduce(
    (acc, s) => acc + s.checks.filter((c) => workflowState[c.id] === 'fail').length,
    0
  );
  const authRisks = authMatrix.filter((a) => a.status === 'fail').length;
  const openCriticalOrHighPorts = parsedPorts.filter(
    (p) => p.state === 'open' && (p.riskLevel === 'Critical' || p.riskLevel === 'High')
  ).length;

  const downloadFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportMarkdown = () => {
    const md = buildMarkdownReport({
      lang,
      scanReport: activeReport,
      workflowState,
      workflowNotes,
      parsedPorts,
      authMatrix,
    });
    const slug = activeReport?.domain || 'assessment';
    downloadFile(`security-report-${slug}.md`, md, 'text/markdown;charset=utf-8');
  };

  const handleExportJson = () => {
    const payload = {
      generatedAt: new Date().toISOString(),
      passiveScan: activeReport,
      parsedPorts,
      workflowState,
      workflowNotes,
      authMatrix,
    };
    const slug = activeReport?.domain || 'assessment';
    downloadFile(
      `security-report-${slug}.json`,
      JSON.stringify(payload, null, 2),
      'application/json;charset=utf-8'
    );
  };

  return (
    <div className="space-y-8">
      {/* Report Action Header */}
      <section className="flex flex-col gap-4 rounded-lg border border-slate-200 bg-white p-6 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-900">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {lang === 'th'
              ? 'รายงานสรุปความปลอดภัยสำหรับผู้บริหารและทีมพัฒนา'
              : 'Executive Security Assessment Report'}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {lang === 'th'
              ? 'รวมผลการสแกนภายนอก ผลวิเคราะห์พอร์ต Nmap และผลการตรวจสิทธิ์ Tier 2 ในรูปแบบพร้อมส่งออก'
              : 'Unified deliverable combining passive perimeter scan, Nmap port surface, 7-step workflow, and Tier 2 auth results.'}
          </p>
        </div>

        <div className="no-print flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleExportMarkdown}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-700 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export Markdown</span>
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 whitespace-nowrap shrink-0"
          >
            <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 whitespace-nowrap shrink-0"
          >
            <Printer className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{lang === 'th' ? 'พิมพ์รายงาน' : 'Print'}</span>
          </button>
        </div>
      </section>

      {/* Consolidated Overview KPIs */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {lang === 'th' ? 'เป้าหมายหลัก' : 'Active Target'}
          </div>
          <div className="mt-2 truncate font-mono text-lg font-bold text-slate-900 dark:text-slate-100">
            {activeReport ? activeReport.domain : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {activeReport ? `Score ${activeReport.score}/100 · Grade ${activeReport.grade}` : 'No passive scan'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {lang === 'th' ? 'ความคืบหน้า Workflow 7 ขั้น' : 'Workflow Progress'}
          </div>
          <div className="mt-2 font-mono text-lg font-bold text-slate-900 tabular-nums dark:text-slate-100">
            {workflowDone} / {workflowTotal}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {workflowRisks} {lang === 'th' ? 'รายการพบความเสี่ยง' : 'risk items flagged'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {lang === 'th' ? 'พอร์ตความเสี่ยงสูง (Nmap)' : 'High-Risk Open Ports'}
          </div>
          <div className="mt-2 font-mono text-lg font-bold text-slate-900 tabular-nums dark:text-slate-100">
            {openCriticalOrHighPorts}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {parsedPorts.length} {lang === 'th' ? 'พอร์ตที่วิเคราะห์แล้ว' : 'ports parsed'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {lang === 'th' ? 'ประเด็นสิทธิ์การเข้าถึง (Tier 2)' : 'Auth & RBAC Risks'}
          </div>
          <div className="mt-2 font-mono text-lg font-bold text-slate-900 tabular-nums dark:text-slate-100">
            {authRisks}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {authMatrix.filter((a) => a.status === 'pass').length} / {authMatrix.length}{' '}
            {lang === 'th' ? 'ผ่านการทดสอบ' : 'verified'}
          </div>
        </div>
      </section>

      {/* Findings Summary Table */}
      {activeReport && (
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-6 py-4 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'th'
                ? `สรุปรายการที่ต้องแก้ไขสำหรับ ${activeReport.domain}`
                : `Remediation Roadmap for ${activeReport.domain}`}
            </h2>
          </div>
          {activeReport.findings.length === 0 ? (
            <div className="p-6 text-sm text-slate-600 dark:text-slate-400">
              {lang === 'th'
                ? 'การตรวจสอบเชิงรับไม่พบความเสี่ยงสำคัญ ควรดำเนินการทดสอบ Tier 2 (Authenticated Web Scan) และ Tier 3 ต่อเนื่อง'
                : 'No passive posture findings flagged. Proceed with Tier 2 authenticated testing and Tier 3 internal server audit.'}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/50 dark:text-slate-400">
                    <th className="px-6 py-3">{lang === 'th' ? 'ระดับ' : 'Severity'}</th>
                    <th className="px-4 py-3">{lang === 'th' ? 'หัวข้อ' : 'Finding'}</th>
                    <th className="px-6 py-3">{lang === 'th' ? 'วิธีแก้ไข' : 'Remediation'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {activeReport.findings.map((f) => (
                    <tr key={f.id}>
                      <td className="px-6 py-3.5 align-top">
                        <SeverityIndicator severity={f.severity} />
                      </td>
                      <td className="px-4 py-3.5 align-top text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {lang === 'th' ? f.titleTh : f.titleEn}
                      </td>
                      <td className="px-6 py-3.5 align-top text-xs text-slate-600 dark:text-slate-300">
                        {lang === 'th' ? f.remediationTh : f.remediationEn}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Scope Limitation Notice */}
      <section className="rounded-lg border border-slate-200 bg-slate-50 p-5 text-xs leading-relaxed text-slate-600 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400">
        <strong className="font-semibold text-slate-800 dark:text-slate-200">
          {lang === 'th' ? 'ข้อจำกัดของการทดสอบจากภายนอก: ' : 'External Testing Boundary: '}
        </strong>
        {lang === 'th'
          ? 'การตรวจสอบจากภายนอกจะมองเห็นเฉพาะบริการ พอร์ต และ Endpoint ที่เปิดสู่อินเทอร์เน็ตเท่านั้น ไม่สามารถยืนยันได้ว่าบริการภายในที่ Firewall ปิดกั้นอยู่ไม่มีช่องโหว่ หรือไม่มีไฟล์อันตรายภายใน Server จึงควรใช้ร่วมกับ Tier 2 (Authenticated Web Scan) และ Tier 3 (Internal Server Audit)'
          : 'External black-box testing observes only internet-accessible surfaces. It cannot verify internal code quality, firewalled services, or host-level malware; combine with Tier 2 authenticated checks and Tier 3 internal server audits.'}
      </section>

      {/* Saved Scan History */}
      <section className="no-print rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-slate-500" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'th' ? 'ประวัติการสแกนล่าสุด' : 'Recent Scan History'}
            </h2>
          </div>
          {history.length > 0 && (
            <button
              type="button"
              onClick={onClearHistory}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-red-600 dark:text-slate-400"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{lang === 'th' ? 'ล้างประวัติ' : 'Clear History'}</span>
            </button>
          )}
        </div>

        {history.length === 0 ? (
          <div className="p-6 text-sm text-slate-500 dark:text-slate-400">
            {lang === 'th' ? 'ยังไม่มีประวัติการสแกนที่บันทึกไว้' : 'No saved scans yet.'}
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {history.map((item) => (
              <div
                key={item.id}
                className="flex flex-col gap-2 px-6 py-3.5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="space-y-0.5">
                  <div className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {item.domain}
                  </div>
                  <div className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
                    {new Date(item.scannedAt).toLocaleString()} · Score {item.score}/100 ({item.grade}) ·{' '}
                    {item.findings.length} findings
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onSelectHistory(item)}
                  className="self-start rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 sm:self-center dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 whitespace-nowrap shrink-0"
                >
                  {activeReport?.id === item.id
                    ? lang === 'th'
                      ? 'กำลังเปิดดู'
                      : 'Active'
                    : lang === 'th'
                      ? 'เปิดรายงานนี้'
                      : 'Load Report'}
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
