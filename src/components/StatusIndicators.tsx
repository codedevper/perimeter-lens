import { AlertOctagon, AlertTriangle, CheckCircle2, Info, MinusCircle, ShieldAlert } from 'lucide-react';
import type { CheckStatus, HeaderStatus, Language, Severity } from '../types/security.ts';

export function SeverityIndicator({ severity }: { severity: Severity }) {
  const config: Record<Severity, { text: string; icon: typeof AlertOctagon }> = {
    Critical: { text: 'text-red-700 dark:text-red-400', icon: AlertOctagon },
    High: { text: 'text-orange-700 dark:text-orange-400', icon: ShieldAlert },
    Medium: { text: 'text-amber-700 dark:text-amber-400', icon: AlertTriangle },
    Low: { text: 'text-sky-700 dark:text-sky-400', icon: Info },
    Info: { text: 'text-slate-600 dark:text-slate-400', icon: Info },
  };
  const { text, icon: Icon } = config[severity];

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold tracking-tight whitespace-nowrap shrink-0 ${text}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{severity}</span>
    </span>
  );
}

export function HeaderStatusIndicator({ status, lang }: { status: HeaderStatus; lang: Language }) {
  if (status === 'pass') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{lang === 'th' ? 'ผ่าน' : 'Pass'}</span>
      </span>
    );
  }
  if (status === 'warn') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400 whitespace-nowrap shrink-0">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{lang === 'th' ? 'ควรปรับปรุง' : 'Hardening'}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400 whitespace-nowrap shrink-0">
      <AlertOctagon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{lang === 'th' ? 'ไม่พบ' : 'Missing'}</span>
    </span>
  );
}

export function CheckStatusLabel({ status, lang }: { status: CheckStatus; lang: Language }) {
  if (status === 'pass') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{lang === 'th' ? 'ผ่าน' : 'Pass'}</span>
      </span>
    );
  }
  if (status === 'fail') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400 whitespace-nowrap shrink-0">
        <AlertOctagon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{lang === 'th' ? 'พบความเสี่ยง' : 'Risk Found'}</span>
      </span>
    );
  }
  if (status === 'na') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
        <MinusCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{lang === 'th' ? 'ไม่เกี่ยวข้อง' : 'N/A'}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
      <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{lang === 'th' ? 'รอตรวจสอบ' : 'Pending'}</span>
    </span>
  );
}
