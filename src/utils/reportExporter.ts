import type {
  AuthAccessCheck,
  CheckStatus,
  Language,
  ParsedPortEntry,
  PassiveScanReport,
} from '../types/security.ts';
import { WORKFLOW_STAGES } from '../data/securityKnowledge.ts';

export function buildMarkdownReport(params: {
  lang: Language;
  scanReport: PassiveScanReport | null;
  workflowState: Record<string, CheckStatus>;
  workflowNotes: Record<string, string>;
  parsedPorts: ParsedPortEntry[];
  authMatrix: AuthAccessCheck[];
}): string {
  const { lang, scanReport, workflowState, workflowNotes, parsedPorts, authMatrix } = params;
  const lines: string[] = [];

  lines.push(
    lang === 'th'
      ? '# รายงานการตรวจสอบความปลอดภัยเว็บไซต์จากภายนอก (External Security Assessment Report)'
      : '# External Website Security Assessment Report'
  );
  lines.push('');
  lines.push(`Generated: ${new Date().toISOString()}`);
  lines.push('');

  if (scanReport) {
    lines.push(lang === 'th' ? '## 1. สรุปผลการสแกนเชิงรับ (Passive External Scan)' : '## 1. Passive External Scan Summary');
    lines.push(`- Target Domain: \`${scanReport.domain}\``);
    lines.push(`- Posture Score: **${scanReport.score}/100 (Grade ${scanReport.grade})**`);
    lines.push(`- Scanned At: ${scanReport.scannedAt}`);
    lines.push(`- HTTP Redirects to HTTPS: ${scanReport.httpRedirectsToHttps ? 'Yes' : 'No'}`);
    lines.push(
      `- TLS Protocol / Cert: ${scanReport.tls.protocol ?? 'Unavailable'} | Days Remaining: ${scanReport.tls.daysRemaining ?? 'N/A'}`
    );
    lines.push(`- DNS A Records: ${scanReport.dns.a.join(', ') || 'None'}`);
    lines.push(`- SPF / DMARC: SPF=${scanReport.dns.spfPresent ? 'Pass' : 'Missing'} / DMARC=${scanReport.dns.dmarcPresent ? 'Pass' : 'Missing'}`);
    lines.push('');

    lines.push(lang === 'th' ? '### Security Headers' : '### Security Headers');
    lines.push('| Header | Status | Observed Value |');
    lines.push('| --- | --- | --- |');
    for (const h of scanReport.headers) {
      lines.push(`| ${h.header} | ${h.status.toUpperCase()} | ${h.value ?? 'Missing'} |`);
    }
    lines.push('');

    lines.push(lang === 'th' ? '### ช่องโหว่และการตั้งค่าที่ควรปรับปรุง (Findings)' : '### Findings & Remediation');
    if (scanReport.findings.length === 0) {
      lines.push(lang === 'th' ? '- ไม่พบประเด็นความเสี่ยงจากการตรวจสอบเชิงรับ' : '- No passive posture issues detected.');
    } else {
      for (const f of scanReport.findings) {
        lines.push(`#### [${f.severity}] ${lang === 'th' ? f.titleTh : f.titleEn}`);
        lines.push(`- Evidence: \`${f.evidence}\``);
        lines.push(`- Impact: ${lang === 'th' ? f.impactTh : f.impactEn}`);
        lines.push(`- Remediation: ${lang === 'th' ? f.remediationTh : f.remediationEn}`);
        lines.push('');
      }
    }
  }

  if (parsedPorts.length > 0) {
    lines.push(lang === 'th' ? '## 2. ผลการวิเคราะห์พอร์ตที่เปิด (Authorized Nmap Surface)' : '## 2. Port Exposure Analysis (Authorized Nmap)');
    lines.push('| Port | Service | Version | State | Risk | Guidance |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const p of parsedPorts) {
      lines.push(
        `| ${p.port}/${p.protocol} | ${p.service} | ${p.version} | ${p.state} | ${p.riskLevel} | ${lang === 'th' ? p.guidanceTh : p.guidanceEn} |`
      );
    }
    lines.push('');
  }

  lines.push(lang === 'th' ? '## 3. ความคืบหน้า 7 ขั้นตอนการตรวจสอบ (Workflow Checklist)' : '## 3. 7-Step External Testing Checklist');
  for (const stage of WORKFLOW_STAGES) {
    lines.push(`### ${lang === 'th' ? stage.titleTh : stage.titleEn}`);
    for (const chk of stage.checks) {
      const status = workflowState[chk.id] ?? 'pending';
      lines.push(`- [${status.toUpperCase()}] ${lang === 'th' ? chk.labelTh : chk.labelEn}`);
    }
    if (workflowNotes[stage.id]?.trim()) {
      lines.push(`  - Notes: ${workflowNotes[stage.id].trim()}`);
    }
    lines.push('');
  }

  lines.push(lang === 'th' ? '## 4. การทดสอบสิทธิ์การเข้าถึง (Authentication & Access Control)' : '## 4. Authentication & Access Control Matrix');
  lines.push('| Category | Role | Status | Check | Notes |');
  lines.push('| --- | --- | --- | --- | --- |');
  for (const item of authMatrix) {
    lines.push(
      `| ${item.category} | ${item.targetRole} | ${item.status.toUpperCase()} | ${lang === 'th' ? item.checkTh : item.checkEn} | ${item.notes || '-'} |`
    );
  }

  lines.push('');
  lines.push(
    lang === 'th'
      ? '> หมายเหตุ: การตรวจสอบจากภายนอกครอบคลุมเฉพาะพื้นผิวที่เข้าถึงได้จากอินเทอร์เน็ต ไม่สามารถยืนยันความปลอดภัยของบริการภายในที่ Firewall ปิดกั้นอยู่ได้'
      : '> Scope Note: External assessment covers internet-reachable surfaces only and cannot verify internal services behind firewalls.'
  );

  return lines.join('\n');
}
