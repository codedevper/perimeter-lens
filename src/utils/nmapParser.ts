import { PORT_RISK_MATRIX } from '../data/securityKnowledge.ts';
import type { ParsedPortEntry } from '../types/security.ts';

const PORT_LINE_REGEX = /^(\d{1,5})\/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/i;

export function parseNmapTextOutput(rawText: string): ParsedPortEntry[] {
  const lines = rawText.split(/\r?\n/);
  const entries: ParsedPortEntry[] = [];
  const seen = new Set<string>();

  for (const rawLine of lines) {
    const line = rawLine.trim();
    const match = PORT_LINE_REGEX.exec(line);
    if (!match) continue;

    const port = Number.parseInt(match[1], 10);
    if (Number.isNaN(port) || port < 1 || port > 65535) continue;

    const protocol = match[2].toUpperCase();
    const state = match[3].toLowerCase();
    const service = match[4];
    const version = (match[5] || '').trim() || 'Not disclosed';

    const key = `${port}/${protocol}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const spec = PORT_RISK_MATRIX.find((item) => item.port === port);
    if (state !== 'open') {
      entries.push({
        port,
        protocol,
        state,
        service,
        version,
        riskLevel: 'Info',
        guidanceTh: `พอร์ตอยู่ในสถานะ ${state} ไม่เปิดรับการเชื่อมต่อโดยตรง`,
        guidanceEn: `Port is ${state} and not directly accepting external connections.`,
      });
      continue;
    }

    if (spec) {
      entries.push({
        port,
        protocol,
        state,
        service,
        version,
        riskLevel: spec.riskLevel,
        guidanceTh: spec.hardeningTh,
        guidanceEn: spec.hardeningEn,
      });
    } else {
      const isDbOrAdmin =
        service.toLowerCase().includes('sql') ||
        service.toLowerCase().includes('mongo') ||
        service.toLowerCase().includes('redis') ||
        port === 5432 ||
        port === 27017 ||
        port === 9200;

      entries.push({
        port,
        protocol,
        state,
        service,
        version,
        riskLevel: isDbOrAdmin ? 'Critical' : 'Medium',
        guidanceTh: isDbOrAdmin
          ? 'บริการฐานข้อมูล/คลัสเตอร์ไม่ควรเปิดสู่สาธารณะ ควรปิดใน Firewall ทันที'
          : 'ตรวจสอบความจำเป็นของการเปิดพอร์ตนี้ต่ออินเทอร์เน็ต และจำกัด IP หากใช้เฉพาะภายใน',
        guidanceEn: isDbOrAdmin
          ? 'Database or internal datastore service should never be publicly exposed.'
          : 'Verify business need for public exposure; restrict via firewall if internal.',
      });
    }
  }

  return entries.sort((a, b) => a.port - b.port);
}
