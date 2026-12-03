import { useEffect, useState } from 'react';
import {
  FileText,
  Layers,
  ListChecks,
  Menu,
  Moon,
  Network,
  Radar,
  Sun,
  X,
} from 'lucide-react';
import { DEFAULT_AUTH_MATRIX } from './data/securityKnowledge.ts';
import type {
  AuthAccessCheck,
  CheckStatus,
  Language,
  ParsedPortEntry,
  PassiveScanReport,
} from './types/security.ts';
import { ScannerView } from './components/ScannerView.tsx';
import { WorkflowView } from './components/WorkflowView.tsx';
import { SurfaceView } from './components/SurfaceView.tsx';
import { TiersAuthView } from './components/TiersAuthView.tsx';
import { ReportView } from './components/ReportView.tsx';

type NavTab = 'scan' | 'workflow' | 'surface' | 'tiers' | 'report';

const STORAGE_KEYS = {
  history: 'perimeterlens_scan_history_v1',
  workflow: 'perimeterlens_workflow_state_v1',
  notes: 'perimeterlens_workflow_notes_v1',
  auth: 'perimeterlens_auth_matrix_v1',
  ports: 'perimeterlens_parsed_ports_v1',
  lang: 'perimeterlens_lang_v1',
  theme: 'perimeterlens_theme_v1',
};

function loadJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('scan');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [lang, setLang] = useState<Language>(() => loadJson<Language>(STORAGE_KEYS.lang, 'th'));
  const [isDark, setIsDark] = useState<boolean>(() => loadJson<boolean>(STORAGE_KEYS.theme, false));

  const [history, setHistory] = useState<PassiveScanReport[]>(() =>
    loadJson<PassiveScanReport[]>(STORAGE_KEYS.history, [])
  );
  const [activeReport, setActiveReport] = useState<PassiveScanReport | null>(() => {
    const saved = loadJson<PassiveScanReport[]>(STORAGE_KEYS.history, []);
    return saved[0] ?? null;
  });

  const [scanLoading, setScanLoading] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const [workflowState, setWorkflowState] = useState<Record<string, CheckStatus>>(() =>
    loadJson<Record<string, CheckStatus>>(STORAGE_KEYS.workflow, {})
  );
  const [workflowNotes, setWorkflowNotes] = useState<Record<string, string>>(() =>
    loadJson<Record<string, string>>(STORAGE_KEYS.notes, {})
  );
  const [parsedPorts, setParsedPorts] = useState<ParsedPortEntry[]>(() =>
    loadJson<ParsedPortEntry[]>(STORAGE_KEYS.ports, [])
  );
  const [authMatrix, setAuthMatrix] = useState<AuthAccessCheck[]>(() =>
    loadJson<AuthAccessCheck[]>(STORAGE_KEYS.auth, DEFAULT_AUTH_MATRIX)
  );

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
    try {
      localStorage.setItem(STORAGE_KEYS.theme, JSON.stringify(isDark));
    } catch {
      // ignore storage quota errors
    }
  }, [isDark]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.lang, JSON.stringify(lang));
    } catch {
      // ignore
    }
  }, [lang]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.history, JSON.stringify(history));
    } catch {
      // ignore
    }
  }, [history]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.workflow, JSON.stringify(workflowState));
    } catch {
      // ignore
    }
  }, [workflowState]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.notes, JSON.stringify(workflowNotes));
    } catch {
      // ignore
    }
  }, [workflowNotes]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.ports, JSON.stringify(parsedPorts));
    } catch {
      // ignore
    }
  }, [parsedPorts]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.auth, JSON.stringify(authMatrix));
    } catch {
      // ignore
    }
  }, [authMatrix]);

  const handleRunScan = async (domain: string, authorized: boolean) => {
    setScanLoading(true);
    setScanError(null);
    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain, authorized }),
      });
      const data = (await response.json()) as PassiveScanReport & { error?: string };
      if (!response.ok) {
        setScanError(data.error || 'Failed to inspect target domain.');
        return;
      }
      setActiveReport(data);
      setHistory((prev) => [data, ...prev.filter((item) => item.id !== data.id)].slice(0, 12));
    } catch {
      setScanError(
        lang === 'th'
          ? 'ไม่สามารถเชื่อมต่อบริการตรวจสอบได้ กรุณาลองใหม่อีกครั้ง'
          : 'Network error while reaching the passive inspection service.'
      );
    } finally {
      setScanLoading(false);
    }
  };

  const handleUpdateWorkflowCheck = (checkId: string, status: CheckStatus) => {
    setWorkflowState((prev) => ({ ...prev, [checkId]: status }));
  };

  const handleUpdateWorkflowNote = (stageId: string, note: string) => {
    setWorkflowNotes((prev) => ({ ...prev, [stageId]: note }));
  };

  const handleUpdateAuthCheck = (id: string, status: CheckStatus, notes?: string) => {
    setAuthMatrix((prev) =>
      prev.map((item) =>
        item.id === id ? { ...item, status, notes: notes !== undefined ? notes : item.notes } : item
      )
    );
  };

  const navItems: {
    id: NavTab;
    labelTh: string;
    labelEn: string;
    icon: typeof Radar;
  }[] = [
    {
      id: 'scan',
      labelTh: 'สแกนภายนอก (Passive)',
      labelEn: 'Passive Perimeter Scan',
      icon: Radar,
    },
    {
      id: 'workflow',
      labelTh: 'ขั้นตอนทดสอบ 7 ระดับ',
      labelEn: '7-Step Testing Workflow',
      icon: ListChecks,
    },
    {
      id: 'surface',
      labelTh: 'พอร์ตและ Nmap Analyzer',
      labelEn: 'Port & Surface Analyzer',
      icon: Network,
    },
    {
      id: 'tiers',
      labelTh: 'โมเดล 3 ระดับและสิทธิ์ API',
      labelEn: '3-Tier & Auth Matrix',
      icon: Layers,
    },
    {
      id: 'report',
      labelTh: 'รายงานสรุปและส่งออก',
      labelEn: 'Executive Report',
      icon: FileText,
    },
  ];

  const activeNav = navItems.find((n) => n.id === activeTab) ?? navItems[0];

  const selectTab = (tab: NavTab) => {
    setActiveTab(tab);
    setMobileMenuOpen(false);
  };

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-200 bg-white lg:flex dark:border-slate-800 dark:bg-slate-900">
        <div className="flex h-16 items-center border-b border-slate-200 px-6 dark:border-slate-800">
          <span className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap dark:text-slate-100">
            PerimeterLens
          </span>
        </div>

        <nav className="flex-1 space-y-1 p-4" aria-label="Primary Navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => selectTab(item.id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/50 dark:text-blue-400'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{lang === 'th' ? item.labelTh : item.labelEn}</span>
              </button>
            );
          })}
        </nav>

        {/* Sidebar Controls */}
        <div className="border-t border-slate-200 p-4 space-y-3 dark:border-slate-800">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center rounded-md bg-slate-100 p-0.5 dark:bg-slate-800">
              <button
                type="button"
                onClick={() => setLang('th')}
                className={`rounded px-2.5 py-1 text-xs font-semibold transition-colors ${
                  lang === 'th'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-500 hover:text-slate-900 dark:text-slate-400'
                }`}
              >
                TH
              </button>
              <button
                type="button"
                onClick={() => setLang('en')}
                className={`rounded px-2.5 py-1 text-xs font-semibold transition-colors ${
                  lang === 'en'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-500 hover:text-slate-900 dark:text-slate-400'
                }`}
              >
                EN
              </button>
            </div>

            <button
              type="button"
              onClick={() => setIsDark((d) => !d)}
              aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
              className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
            >
              {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
          <p className="text-xs leading-normal text-slate-500 dark:text-slate-400">
            {lang === 'th'
              ? 'ใช้ตรวจสอบเฉพาะระบบที่เป็นเจ้าของหรือได้รับอนุญาต'
              : 'Authorized security posture assessment only.'}
          </p>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/50"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 flex w-72 flex-col bg-white dark:bg-slate-900">
            <div className="flex h-14 items-center justify-between border-b border-slate-200 px-5 dark:border-slate-800">
              <span className="text-base font-bold text-slate-900 dark:text-slate-100">
                PerimeterLens
              </span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation"
                className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 p-4">
              {navItems.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => selectTab(item.id)}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm font-medium ${
                      isActive
                        ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/50 dark:text-blue-400'
                        : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{lang === 'th' ? item.labelTh : item.labelEn}</span>
                  </button>
                );
              })}
            </nav>
            <div className="flex items-center justify-between border-t border-slate-200 p-4 dark:border-slate-800">
              <div className="flex items-center rounded-md bg-slate-100 p-0.5 dark:bg-slate-800">
                <button
                  type="button"
                  onClick={() => setLang('th')}
                  className={`rounded px-2.5 py-1 text-xs font-semibold ${
                    lang === 'th'
                      ? 'bg-white text-slate-900 dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-500'
                  }`}
                >
                  TH
                </button>
                <button
                  type="button"
                  onClick={() => setLang('en')}
                  className={`rounded px-2.5 py-1 text-xs font-semibold ${
                    lang === 'en'
                      ? 'bg-white text-slate-900 dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-500'
                  }`}
                >
                  EN
                </button>
              </div>
              <button
                type="button"
                onClick={() => setIsDark((d) => !d)}
                aria-label="Toggle color theme"
                className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-slate-200 bg-white text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
              >
                {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 sm:px-8 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="rounded-md p-2 text-slate-600 hover:bg-slate-100 lg:hidden dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-sm">
              <span className="hidden font-medium text-slate-500 sm:inline whitespace-nowrap dark:text-slate-400">
                External Security Workbench
              </span>
              <span className="hidden text-slate-300 sm:inline dark:text-slate-700">/</span>
              <span className="truncate font-semibold text-slate-900 dark:text-slate-100">
                {lang === 'th' ? activeNav.labelTh : activeNav.labelEn}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setActiveTab('report')}
            className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
          >
            {lang === 'th' ? 'รายงานสรุป' : 'View Report'}
          </button>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 p-4 sm:p-8">
          {activeTab === 'scan' && (
            <ScannerView
              lang={lang}
              report={activeReport}
              loading={scanLoading}
              error={scanError}
              onRunScan={handleRunScan}
              onNavigateReport={() => setActiveTab('report')}
            />
          )}

          {activeTab === 'workflow' && (
            <WorkflowView
              lang={lang}
              workflowState={workflowState}
              workflowNotes={workflowNotes}
              onUpdateCheck={handleUpdateWorkflowCheck}
              onUpdateNote={handleUpdateWorkflowNote}
            />
          )}

          {activeTab === 'surface' && (
            <SurfaceView
              lang={lang}
              parsedPorts={parsedPorts}
              onSetParsedPorts={setParsedPorts}
            />
          )}

          {activeTab === 'tiers' && (
            <TiersAuthView
              lang={lang}
              authMatrix={authMatrix}
              onUpdateAuthCheck={handleUpdateAuthCheck}
            />
          )}

          {activeTab === 'report' && (
            <ReportView
              lang={lang}
              activeReport={activeReport}
              history={history}
              workflowState={workflowState}
              workflowNotes={workflowNotes}
              parsedPorts={parsedPorts}
              authMatrix={authMatrix}
              onSelectHistory={(rep) => {
                setActiveReport(rep);
                setActiveTab('scan');
              }}
              onClearHistory={() => {
                setHistory([]);
                setActiveReport(null);
              }}
            />
          )}
        </main>
      </div>
    </div>
  );
}
