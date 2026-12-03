export type Language = 'th' | 'en';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

export type HeaderStatus = 'pass' | 'warn' | 'fail';

export type CheckStatus = 'pending' | 'pass' | 'fail' | 'na';

export interface DnsSummary {
  a: string[];
  aaaa: string[];
  mx: { exchange: string; priority: number }[];
  ns: string[];
  txtCount: number;
  spfPresent: boolean;
  spfRecord: string | null;
  dmarcPresent: boolean;
  dmarcRecord: string | null;
  dnsProviderHint: string | null;
}

export interface TlsSummary {
  supported: boolean;
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  subjectCN: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  sanCount: number;
}

export interface SecurityHeaderCheck {
  header: string;
  label: string;
  status: HeaderStatus;
  value: string | null;
  recommendation: string;
  importance: 'High' | 'Medium' | 'Low';
}

export interface CookieAuditItem {
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string | null;
}

export interface HygieneFileCheck {
  path: string;
  found: boolean;
  statusCode: number | null;
  note: string;
}

export interface TechFingerprint {
  serverHeader: string | null;
  poweredByHeader: string | null;
  detectedStack: string[];
  cdnOrWaf: string | null;
  headerLeakage: boolean;
}

export interface SecurityFinding {
  id: string;
  severity: Severity;
  category: string;
  titleTh: string;
  titleEn: string;
  evidence: string;
  impactTh: string;
  impactEn: string;
  remediationTh: string;
  remediationEn: string;
  configSnippet?: string;
}

export interface PassiveScanReport {
  id: string;
  domain: string;
  scannedAt: string;
  durationMs: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  httpStatus: number | null;
  httpsReachable: boolean;
  httpRedirectsToHttps: boolean;
  finalUrl: string | null;
  dns: DnsSummary;
  tls: TlsSummary;
  headers: SecurityHeaderCheck[];
  cookies: CookieAuditItem[];
  hygieneFiles: HygieneFileCheck[];
  fingerprint: TechFingerprint;
  findings: SecurityFinding[];
}

export interface WorkflowCheckItem {
  id: string;
  labelTh: string;
  labelEn: string;
  detailTh: string;
  detailEn: string;
}

export interface WorkflowStage {
  stepNumber: number;
  id: string;
  titleTh: string;
  titleEn: string;
  objectiveTh: string;
  objectiveEn: string;
  cliReference: {
    tool: string;
    command: string;
    noteTh: string;
    noteEn: string;
  }[];
  checks: WorkflowCheckItem[];
}

export interface PortRiskSpec {
  port: number;
  protocol: 'TCP';
  service: string;
  riskLevel: 'Critical' | 'High' | 'Medium' | 'Low';
  riskTh: string;
  riskEn: string;
  hardeningTh: string;
  hardeningEn: string;
}

export interface ParsedPortEntry {
  port: number;
  protocol: string;
  state: string;
  service: string;
  version: string;
  riskLevel: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  guidanceTh: string;
  guidanceEn: string;
}

export interface AuthAccessCheck {
  id: string;
  category: string;
  checkTh: string;
  checkEn: string;
  targetRole: string;
  status: CheckStatus;
  notes: string;
}
