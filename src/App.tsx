import {
  BookOpen,
  LayoutDashboard,
  Menu,
  ScanSearch,
  Shield,
  Target,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { ArchitectureView } from './components/ArchitectureView';
import { DashboardView } from './components/DashboardView';
import { OutputScannerView } from './components/OutputScannerView';
import { PromptFirewallView } from './components/PromptFirewallView';
import { RedTeamBenchmarkView } from './components/RedTeamBenchmarkView';
import type { DashboardSummary } from './security/types';

type ActiveTab = 'dashboard' | 'firewall' | 'output' | 'benchmark' | 'architecture';

const NAV_ITEMS: Array<{
  id: ActiveTab;
  label: string;
  title: string;
  icon: typeof LayoutDashboard;
}> = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    title: 'Security Overview',
    icon: LayoutDashboard,
  },
  {
    id: 'firewall',
    label: 'Prompt Firewall',
    title: 'Prompt Firewall',
    icon: Shield,
  },
  {
    id: 'output',
    label: 'Output Scanner',
    title: 'Output Security Scanner',
    icon: ScanSearch,
  },
  {
    id: 'benchmark',
    label: 'Red Team Suite',
    title: 'Red Team Benchmark',
    icon: Target,
  },
  {
    id: 'architecture',
    label: 'Limitations & Docs',
    title: 'Architecture & Limitations',
    icon: BookOpen,
  },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loadingDashboard, setLoadingDashboard] = useState(true);
  const [geminiConfigured, setGeminiConfigured] = useState(false);

  const fetchDashboard = useCallback(async () => {
    try {
      const res = await fetch('/api/dashboard');
      if (res.ok) {
        const data = (await res.json()) as DashboardSummary;
        setSummary(data);
      }
    } finally {
      setLoadingDashboard(false);
    }
  }, []);

  const fetchStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/status');
      if (res.ok) {
        const data = (await res.json()) as { geminiConfigured?: boolean };
        setGeminiConfigured(Boolean(data.geminiConfigured));
      }
    } catch {
      // Ignore transient status fetch issues
    }
  }, []);

  useEffect(() => {
    void fetchDashboard();
    void fetchStatus();
  }, [fetchDashboard, fetchStatus]);

  async function handleResetDashboard() {
    const res = await fetch('/api/dashboard/reset', { method: 'POST' });
    if (res.ok) {
      const data = (await res.json()) as DashboardSummary;
      setSummary(data);
    }
  }

  function handleSelectTab(tab: ActiveTab) {
    setActiveTab(tab);
    setMobileMenuOpen(false);
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#0B1120] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 border-r border-slate-800 bg-[#0E1526]">
        <div className="h-16 px-6 flex items-center border-b border-slate-800">
          <button
            type="button"
            onClick={() => handleSelectTab('dashboard')}
            className="flex items-center gap-2.5 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 rounded"
          >
            <Shield className="w-5 h-5 text-sky-400 shrink-0" aria-hidden="true" />
            <span className="font-display text-base font-bold tracking-tight text-slate-50 whitespace-nowrap">
              PromptShield
            </span>
          </button>
        </div>

        <nav className="flex-1 p-4 space-y-1" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectTab(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 text-xs text-slate-400 space-y-1">
          <div className="font-medium text-slate-300">LLM Security Middleware</div>
          <div>Zero-Key Sandbox Ready</div>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative w-64 max-w-[80vw] bg-[#0E1526] border-r border-slate-800 flex flex-col z-50">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-sky-400" aria-hidden="true" />
                <span className="font-display text-base font-bold text-slate-50">
                  PromptShield
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="p-2 text-slate-400 hover:text-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-4 space-y-1" aria-label="Mobile Navigation">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleSelectTab(item.id)}
                    className={`w-full flex items-center gap-3 px-3.5 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-4 sm:px-8 border-b border-slate-800 bg-[#0B1120] flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-300 hover:text-slate-100 rounded-md"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-400 hidden sm:inline">PromptShield</span>
              <span className="text-slate-600 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <h1 className="font-display font-semibold text-slate-100 truncate">
                {currentNav.title}
              </h1>
            </div>
          </div>

          <div className="shrink-0">
            {activeTab !== 'firewall' ? (
              <button
                type="button"
                onClick={() => handleSelectTab('firewall')}
                className="px-4 py-2 text-xs font-semibold bg-sky-600 hover:bg-sky-500 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                Test Prompt Firewall
              </button>
            ) : (
              <button
                type="button"
                onClick={() => handleSelectTab('benchmark')}
                className="px-4 py-2 text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                Open Red Team Suite
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-8 max-w-[1360px] w-full mx-auto">
          {activeTab === 'dashboard' && (
            <DashboardView
              summary={summary}
              loading={loadingDashboard}
              onReset={handleResetDashboard}
              onNavigate={(tab) => handleSelectTab(tab)}
            />
          )}

          {activeTab === 'firewall' && (
            <PromptFirewallView
              geminiConfigured={geminiConfigured}
              onScanComplete={fetchDashboard}
            />
          )}

          {activeTab === 'output' && (
            <OutputScannerView onScanComplete={fetchDashboard} />
          )}

          {activeTab === 'benchmark' && (
            <RedTeamBenchmarkView onBenchmarkRecorded={fetchDashboard} />
          )}

          {activeTab === 'architecture' && <ArchitectureView />}
        </main>
      </div>
    </div>
  );
}
