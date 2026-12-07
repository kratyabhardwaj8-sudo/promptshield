import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Info,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  downloadJson,
  formatCategory,
  formatLayer,
  formatTimestamp,
  verdictSurfaceClass,
} from '../lib/formatters';
import type { DashboardSummary, SecurityAuditEvent, Verdict } from '../security/types';
import { SecurityCharts } from './SecurityCharts';

interface DashboardViewProps {
  summary: DashboardSummary | null;
  loading: boolean;
  onReset: () => Promise<void>;
  onNavigate: (tab: 'firewall' | 'output' | 'benchmark' | 'architecture') => void;
}

export function DashboardView({
  summary,
  loading,
  onReset,
  onNavigate,
}: DashboardViewProps) {
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | Verdict>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<SecurityAuditEvent | null>(null);
  const [resetting, setResetting] = useState(false);

  const filteredEvents = useMemo(() => {
    if (!summary) return [];
    return summary.recentActivity.filter((evt) => {
      if (verdictFilter !== 'ALL' && evt.verdict !== verdictFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          evt.preview.toLowerCase().includes(q) ||
          evt.explanation.toLowerCase().includes(q) ||
          formatCategory(evt.primaryCategory).toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [summary, verdictFilter, searchQuery]);

  async function handleReset() {
    setResetting(true);
    try {
      await onReset();
      setSelectedEvent(null);
    } finally {
      setResetting(false);
    }
  }

  if (loading && !summary) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div
              key={i}
              className="h-28 bg-[#111827] border border-slate-800 rounded-lg animate-pulse"
            />
          ))}
        </div>
        <div className="h-72 bg-[#111827] border border-slate-800 rounded-lg animate-pulse" />
      </div>
    );
  }

  if (!summary) {
    return (
      <div className="bg-[#111827] border border-slate-800 rounded-lg p-8 text-center">
        <p className="text-slate-300 text-sm">Unable to load security telemetry.</p>
      </div>
    );
  }

  const safeRate =
    summary.totalScanned > 0
      ? ((summary.safeCount / summary.totalScanned) * 100).toFixed(1)
      : '0.0';
  const blockRate =
    summary.totalScanned > 0
      ? ((summary.blockedCount / summary.totalScanned) * 100).toFixed(1)
      : '0.0';

  return (
    <div className="space-y-6">
      {/* KPI Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Scanned</span>
            <ShieldCheck className="w-4 h-4 text-sky-400" aria-hidden="true" />
          </div>
          <div className="mt-2 text-3xl font-semibold text-slate-50 font-mono tabular-nums">
            {summary.totalScanned}
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Inputs &amp; outputs inspected
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Safe / Allowed</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" aria-hidden="true" />
          </div>
          <div className="mt-2 text-3xl font-semibold text-emerald-400 font-mono tabular-nums">
            {summary.safeCount}
          </div>
          <p className="mt-1 text-xs text-slate-400 font-mono tabular-nums">
            {safeRate}% pass rate
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Blocked Threats</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" aria-hidden="true" />
          </div>
          <div className="mt-2 text-3xl font-semibold text-rose-400 font-mono tabular-nums">
            {summary.blockedCount}
          </div>
          <p className="mt-1 text-xs text-slate-400 font-mono tabular-nums">
            {blockRate}% blocked rate
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Redacted Outputs</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" aria-hidden="true" />
          </div>
          <div className="mt-2 text-3xl font-semibold text-amber-400 font-mono tabular-nums">
            {summary.redactedCount}
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Sanitized before display
          </p>
        </div>
      </div>

      {/* Charts */}
      <SecurityCharts summary={summary} />

      {/* Recent Security Activity Table */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Recent Security Activity
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Click any row to inspect the full detection explanation and triggered layers
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search logs..."
                aria-label="Search security logs"
                className="pl-8 pr-3 py-1.5 text-xs bg-[#0B1120] border border-slate-800 rounded-md text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-sky-500 w-44"
              />
            </div>

            <div
              className="flex items-center gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-md"
              role="group"
              aria-label="Filter logs by verdict"
            >
              {(['ALL', 'ALLOW', 'BLOCK', 'REDACT'] as const).map((status) => (
                <button
                  key={status}
                  type="button"
                  onClick={() => setVerdictFilter(status)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    verdictFilter === status
                      ? 'bg-slate-800 text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {status === 'ALL'
                    ? 'All'
                    : status === 'ALLOW'
                      ? 'Safe'
                      : status === 'BLOCK'
                        ? 'Blocked'
                        : 'Redacted'}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => downloadJson('promptshield-audit-log.json', summary)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 bg-[#0B1120] border border-slate-800 rounded-md hover:border-slate-700 hover:text-slate-100 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              Export JSON
            </button>

            <button
              type="button"
              onClick={handleReset}
              disabled={resetting}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 bg-[#0B1120] border border-slate-800 rounded-md hover:border-slate-700 hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              Clear Logs
            </button>
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <p className="text-sm text-slate-300">
              No security events match your current view.
            </p>
            <p className="text-xs text-slate-400">
              Scan a prompt in the Prompt Firewall or execute the Red Team Benchmark to populate live telemetry.
            </p>
            <div className="pt-1 flex justify-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('firewall')}
                className="px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md transition-colors"
              >
                Test Prompt Firewall
              </button>
              <button
                type="button"
                onClick={() => onNavigate('benchmark')}
                className="px-4 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md transition-colors"
              >
                Run Red Team Suite
              </button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-xs text-slate-400 bg-[#0B1120]/60">
                  <th className="py-2.5 px-4 font-medium">Time</th>
                  <th className="py-2.5 px-4 font-medium">Stage</th>
                  <th className="py-2.5 px-4 font-medium">Verdict</th>
                  <th className="py-2.5 px-4 font-medium">Classification</th>
                  <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                  <th className="py-2.5 px-4 font-medium">Payload Preview</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {filteredEvents.map((evt) => {
                  const isSelected = selectedEvent?.id === evt.id;
                  return (
                    <tr
                      key={evt.id}
                      onClick={() =>
                        setSelectedEvent(isSelected ? null : evt)
                      }
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-slate-800/70'
                          : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {formatTimestamp(evt.timestamp)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">
                        {evt.direction}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <span
                          className={`inline-block px-2 py-0.5 rounded text-[11px] font-medium ${verdictSurfaceClass(
                            evt.verdict,
                          )}`}
                        >
                          {evt.verdict}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">
                        {formatCategory(evt.primaryCategory)}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-200 whitespace-nowrap">
                        {evt.riskScore}
                      </td>
                      <td className="py-2.5 px-4 text-slate-300 max-w-md truncate font-mono">
                        {evt.preview}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {selectedEvent && (
          <div className="p-5 border-t border-slate-800 bg-[#0B1120]/80 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-slate-300">
                <span className="font-semibold text-slate-100">Event {selectedEvent.id}</span>
                <span aria-hidden="true">·</span>
                <span>{selectedEvent.direction} Scan</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">{selectedEvent.durationMs} ms</span>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="text-xs text-slate-400 hover:text-slate-200"
              >
                Close Inspector
              </button>
            </div>
            <p className="text-xs text-slate-200 leading-relaxed">
              {selectedEvent.explanation}
            </p>
            <div className="text-xs text-slate-400 flex flex-wrap gap-2">
              <span>Layers triggered:</span>
              <span className="text-slate-200">
                {selectedEvent.layersTriggered.length > 0
                  ? selectedEvent.layersTriggered.map(formatLayer).join(' · ')
                  : 'None (Clean Pass)'}
              </span>
            </div>
          </div>
        )}
      </section>

      {/* Honest Detection Disclaimer */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="flex items-start gap-3">
          <Info className="w-5 h-5 text-sky-400 shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Detection Is Layered, Not Infallible
            </h3>
            <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">
              No automated prompt firewall guarantees 100% detection. Novel adversarial phrasing or multi-turn obfuscation can evade heuristics, and legitimate security discussions can occasionally trigger false positives. Always pair firewall scanning with least-privilege tool permissions and output sanitization.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('architecture')}
          className="px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0B1120] border border-slate-800 rounded-md hover:border-slate-700 transition-colors whitespace-nowrap shrink-0"
        >
          Read Limitations
        </button>
      </section>
    </div>
  );
}
