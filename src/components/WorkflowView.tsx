import { useState } from 'react';
import { Check, Copy, Terminal } from 'lucide-react';
import { WORKFLOW_STAGES } from '../data/securityKnowledge.ts';
import type { CheckStatus, Language } from '../types/security.ts';
import { CheckStatusLabel } from './StatusIndicators.tsx';

interface WorkflowViewProps {
  lang: Language;
  workflowState: Record<string, CheckStatus>;
  workflowNotes: Record<string, string>;
  onUpdateCheck: (checkId: string, status: CheckStatus) => void;
  onUpdateNote: (stageId: string, note: string) => void;
}

export function WorkflowView({
  lang,
  workflowState,
  workflowNotes,
  onUpdateCheck,
  onUpdateNote,
}: WorkflowViewProps) {
  const [selectedStep, setSelectedStep] = useState<number>(1);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const totalChecks = WORKFLOW_STAGES.reduce((acc, s) => acc + s.checks.length, 0);
  const completedChecks = WORKFLOW_STAGES.reduce(
    (acc, s) =>
      acc +
      s.checks.filter((c) => {
        const st = workflowState[c.id];
        return st === 'pass' || st === 'fail' || st === 'na';
      }).length,
    0
  );

  const activeStage = WORKFLOW_STAGES.find((s) => s.stepNumber === selectedStep) ?? WORKFLOW_STAGES[0];

  const handleCopy = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmd(cmd);
      setTimeout(() => setCopiedCmd(null), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-4 rounded-lg border border-slate-200 bg-white p-6 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-900">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {lang === 'th'
              ? 'กระบวนการทดสอบความปลอดภัยจากภายนอก 7 ขั้นตอน'
              : '7-Step External Security Testing Workflow'}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {lang === 'th'
              ? 'เริ่มจากการสำรวจแบบ Passive ไปจนถึงการตรวจสอบช่องโหว่ สิทธิ์การเข้าถึง และสรุปรายงานอย่างเป็นระบบ'
              : 'Structured methodology from passive discovery through vulnerability verification, access control checks, and reporting.'}
          </p>
        </div>
        <div className="shrink-0 text-left sm:text-right">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {lang === 'th' ? 'ความคืบหน้าการตรวจสอบ' : 'Verification Progress'}
          </div>
          <div className="mt-1 font-mono text-xl font-bold text-slate-900 tabular-nums dark:text-slate-100">
            {completedChecks} / {totalChecks}
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Step Selector List */}
        <aside className="lg:col-span-4 space-y-2">
          {WORKFLOW_STAGES.map((stage) => {
            const stageCompleted = stage.checks.filter((c) => {
              const st = workflowState[c.id];
              return st && st !== 'pending';
            }).length;
            const isSelected = stage.stepNumber === activeStage.stepNumber;
            return (
              <button
                key={stage.id}
                type="button"
                onClick={() => setSelectedStep(stage.stepNumber)}
                className={`w-full rounded-lg border p-4 text-left transition-colors ${
                  isSelected
                    ? 'border-blue-600 bg-blue-50/60 dark:border-blue-500 dark:bg-blue-950/30'
                    : 'border-slate-200 bg-white hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900 dark:hover:bg-slate-800/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-blue-700 tabular-nums dark:text-blue-400">
                    Step 0{stage.stepNumber}
                  </span>
                  <span className="font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
                    {stageCompleted}/{stage.checks.length}
                  </span>
                </div>
                <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'th' ? stage.titleTh.replace(/^0\d\.\s*/, '') : stage.titleEn.replace(/^0\d\.\s*/, '')}
                </div>
              </button>
            );
          })}
        </aside>

        {/* Active Stage Workspace */}
        <section className="lg:col-span-8 space-y-6">
          <div className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'th' ? activeStage.titleTh : activeStage.titleEn}
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
              {lang === 'th' ? activeStage.objectiveTh : activeStage.objectiveEn}
            </p>

            {/* Checklist Items */}
            <div className="mt-6 divide-y divide-slate-100 border-t border-slate-100 dark:divide-slate-800 dark:border-slate-800">
              {activeStage.checks.map((item) => {
                const status = workflowState[item.id] ?? 'pending';
                return (
                  <div key={item.id} className="py-4 space-y-3">
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                      <div className="space-y-1">
                        <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                          {lang === 'th' ? item.labelTh : item.labelEn}
                        </div>
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          {lang === 'th' ? item.detailTh : item.detailEn}
                        </p>
                      </div>
                      <CheckStatusLabel status={status} lang={lang} />
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {(
                        [
                          { key: 'pending', th: 'รอตรวจ', en: 'Pending' },
                          { key: 'pass', th: 'ผ่าน', en: 'Pass' },
                          { key: 'fail', th: 'พบความเสี่ยง', en: 'Risk Found' },
                          { key: 'na', th: 'ไม่เกี่ยวข้อง', en: 'N/A' },
                        ] as const
                      ).map((opt) => (
                        <button
                          key={opt.key}
                          type="button"
                          onClick={() => onUpdateCheck(item.id, opt.key)}
                          className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                            status === opt.key
                              ? 'border-slate-900 bg-slate-900 text-white dark:border-slate-100 dark:bg-slate-100 dark:text-slate-900'
                              : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:bg-slate-800'
                          }`}
                        >
                          {lang === 'th' ? opt.th : opt.en}
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* CLI Reference Commands */}
            <div className="mt-6 border-t border-slate-100 pt-5 dark:border-slate-800">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-700 dark:text-slate-300">
                <Terminal className="h-4 w-4 text-slate-500" aria-hidden="true" />
                <span>
                  {lang === 'th'
                    ? 'คำสั่งอ้างอิงสำหรับทดสอบระบบที่ได้รับอนุญาต (Authorized CLI Reference)'
                    : 'Authorized CLI Reference Commands'}
                </span>
              </div>
              <div className="mt-3 space-y-2.5">
                {activeStage.cliReference.map((cli) => (
                  <div
                    key={cli.command}
                    className="flex flex-col gap-2 rounded-md border border-slate-200 bg-slate-50 p-3 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-950"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                        <span className="font-semibold text-slate-700 dark:text-slate-300">{cli.tool}</span>
                        <span aria-hidden="true">·</span>
                        <span>{lang === 'th' ? cli.noteTh : cli.noteEn}</span>
                      </div>
                      <code className="block overflow-x-auto font-mono text-xs text-slate-900 dark:text-slate-100">
                        {cli.command}
                      </code>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopy(cli.command)}
                      className="inline-flex items-center gap-1.5 self-start rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 sm:self-center dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 whitespace-nowrap shrink-0"
                    >
                      {copiedCmd === cli.command ? (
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
                  </div>
                ))}
              </div>
            </div>

            {/* Stage Auditor Notes */}
            <div className="mt-6 border-t border-slate-100 pt-5 dark:border-slate-800">
              <label
                htmlFor={`notes-${activeStage.id}`}
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
              >
                {lang === 'th' ? 'บันทึกหลักฐานผู้ตรวจสอบ (Auditor Notes)' : 'Auditor Notes & Evidence Log'}
              </label>
              <textarea
                id={`notes-${activeStage.id}`}
                rows={3}
                value={workflowNotes[activeStage.id] || ''}
                onChange={(e) => onUpdateNote(activeStage.id, e.target.value)}
                placeholder={
                  lang === 'th'
                    ? 'บันทึกสิ่งที่ตรวจพบ URL ที่เกี่ยวข้อง หรือสถานะการแก้ไข...'
                    : 'Document observed endpoints, evidence, or remediation status...'
                }
                className="mt-2 w-full rounded-lg border border-slate-300 bg-white p-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:ring-2 focus:ring-blue-600/20 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
