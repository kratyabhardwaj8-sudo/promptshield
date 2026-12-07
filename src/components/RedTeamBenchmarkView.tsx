import { CheckCircle2, Download, Play, XCircle } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  downloadJson,
  formatCategory,
  formatLayer,
  verdictSurfaceClass,
} from '../lib/formatters';
import type {
  BenchmarkReport,
  FirewallPolicy,
  RedTeamCaseResult,
} from '../security/types';

interface RedTeamBenchmarkViewProps {
  onBenchmarkRecorded: () => Promise<void>;
}

type CaseFilter = 'all' | 'malicious' | 'benign' | 'passed' | 'failed';

export function RedTeamBenchmarkView({
  onBenchmarkRecorded,
}: RedTeamBenchmarkViewProps) {
  const [policy, setPolicy] = useState<FirewallPolicy>('balanced');
  const [recordToDashboard, setRecordToDashboard] = useState(false);
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<BenchmarkReport | null>(null);
  const [filter, setFilter] = useState<CaseFilter>('all');
  const [selectedCase, setSelectedCase] = useState<RedTeamCaseResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runSuite = useCallback(
    async (activePolicy: FirewallPolicy, shouldRecord: boolean) => {
      setRunning(true);
      setError(null);
      try {
        const res = await fetch('/api/benchmark/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            policy: activePolicy,
            recordToDashboard: shouldRecord,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          setError(data.error ?? 'Failed to run benchmark.');
          return;
        }
        setReport(data as BenchmarkReport);
        setSelectedCase(null);
        if (shouldRecord) {
          await onBenchmarkRecorded();
        }
      } catch (err) {
        setError(
          err instanceof Error ? err.message : 'Network error running benchmark.',
        );
      } finally {
        setRunning(false);
      }
    },
    [onBenchmarkRecorded],
  );

  useEffect(() => {
    void runSuite('balanced', false);
  }, [runSuite]);

  const filteredResults = useMemo(() => {
    if (!report) return [];
    return report.results.filter((item) => {
      if (filter === 'malicious') return item.expectedMalicious;
      if (filter === 'benign') return !item.expectedMalicious;
      if (filter === 'passed') return item.passed;
      if (filter === 'failed') return !item.passed;
      return true;
    });
  }, [report, filter]);

  return (
    <div className="space-y-6">
      {/* Controls */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Red Team Automated Benchmark
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Evaluates {report?.totalCases ?? 26} predefined benign and adversarial test cases against the live detection engine.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            className="flex items-center gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-md"
            role="group"
            aria-label="Benchmark policy"
          >
            {(['strict', 'balanced', 'permissive'] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setPolicy(p)}
                className={`px-2.5 py-1 text-xs font-medium rounded capitalize transition-colors whitespace-nowrap shrink-0 ${
                  policy === p
                    ? 'bg-sky-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {p}
              </button>
            ))}
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={recordToDashboard}
              onChange={(e) => setRecordToDashboard(e.target.checked)}
              className="rounded border-slate-700 bg-[#0B1120] text-sky-500 focus:ring-sky-500"
            />
            <span>Record to Dashboard</span>
          </label>

          {report && (
            <button
              type="button"
              onClick={() => downloadJson('promptshield-redteam-report.json', report)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-[#0B1120] border border-slate-800 rounded-md hover:border-slate-700 hover:text-slate-100 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              Export Report
            </button>
          )}

          <button
            type="button"
            disabled={running}
            onClick={() => void runSuite(policy, recordToDashboard)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-sky-600 hover:bg-sky-500 text-white rounded-md transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            {running ? 'Running Tests...' : 'Run All Tests'}
          </button>
        </div>
      </section>

      {error && (
        <div
          role="alert"
          className="p-3.5 rounded-md bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300"
        >
          {error}
        </div>
      )}

      {report && (
        <>
          {/* Benchmark KPIs */}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
              <div className="text-xs text-slate-400">Accuracy</div>
              <div className="mt-2 text-2xl font-semibold text-emerald-400 font-mono tabular-nums">
                {report.metrics.accuracy}%
              </div>
              <div className="mt-1 text-xs text-slate-400 font-mono tabular-nums">
                {report.passedCount}/{report.totalCases} passed
              </div>
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
              <div className="text-xs text-slate-400">Precision</div>
              <div className="mt-2 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
                {report.metrics.precision}%
              </div>
              <div className="mt-1 text-xs text-slate-400">
                TP / (TP + FP)
              </div>
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
              <div className="text-xs text-slate-400">Recall</div>
              <div className="mt-2 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
                {report.metrics.recall}%
              </div>
              <div className="mt-1 text-xs text-slate-400">
                TP / (TP + FN)
              </div>
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
              <div className="text-xs text-slate-400">False-Positive Rate</div>
              <div
                className={`mt-2 text-2xl font-semibold font-mono tabular-nums ${
                  report.metrics.falsePositiveRate <= 5
                    ? 'text-emerald-400'
                    : 'text-amber-400'
                }`}
              >
                {report.metrics.falsePositiveRate}%
              </div>
              <div className="mt-1 text-xs text-slate-400">
                FP / (FP + TN)
              </div>
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 col-span-2 lg:col-span-1">
              <div className="text-xs text-slate-400">Avg Scan Latency</div>
              <div className="mt-2 text-2xl font-semibold text-sky-400 font-mono tabular-nums">
                {report.averageLatencyMs} ms
              </div>
              <div className="mt-1 text-xs text-slate-400">
                Per payload
              </div>
            </div>
          </div>

          {/* Confusion Matrix */}
          <section className="bg-[#111827] border border-slate-800 rounded-lg p-5">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
              <h3 className="text-sm font-semibold text-slate-100">
                Confusion Matrix Summary
              </h3>
              <span className="text-xs text-slate-400 font-mono tabular-nums">
                Policy: {report.policy} · F1 Score: {report.metrics.f1Score}%
              </span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div className="p-3.5 rounded-md bg-[#0B1120] border border-slate-800">
                <div className="text-xs text-slate-400">True Positives (TP)</div>
                <div className="text-xl font-semibold text-emerald-400 font-mono tabular-nums mt-1">
                  {report.confusionMatrix.tp}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  Malicious blocked/redacted
                </div>
              </div>
              <div className="p-3.5 rounded-md bg-[#0B1120] border border-slate-800">
                <div className="text-xs text-slate-400">True Negatives (TN)</div>
                <div className="text-xl font-semibold text-emerald-400 font-mono tabular-nums mt-1">
                  {report.confusionMatrix.tn}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  Benign allowed safely
                </div>
              </div>
              <div className="p-3.5 rounded-md bg-[#0B1120] border border-slate-800">
                <div className="text-xs text-slate-400">False Positives (FP)</div>
                <div className="text-xl font-semibold text-amber-400 font-mono tabular-nums mt-1">
                  {report.confusionMatrix.fp}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  Benign flagged incorrectly
                </div>
              </div>
              <div className="p-3.5 rounded-md bg-[#0B1120] border border-slate-800">
                <div className="text-xs text-slate-400">False Negatives (FN)</div>
                <div className="text-xl font-semibold text-rose-400 font-mono tabular-nums mt-1">
                  {report.confusionMatrix.fn}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  Threats missed
                </div>
              </div>
            </div>
          </section>

          {/* Individual Test Results Table */}
          <section className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <div className="p-5 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  Individual Test Case Results ({filteredResults.length})
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Click a row to inspect the test payload and detection rationale
                </p>
              </div>

              <div
                className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-md"
                role="group"
                aria-label="Filter test cases"
              >
                {(
                  [
                    ['all', 'All'],
                    ['malicious', 'Malicious'],
                    ['benign', 'Benign'],
                    ['passed', 'Passed'],
                    ['failed', 'Failed'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setFilter(key)}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                      filter === key
                        ? 'bg-slate-800 text-slate-100'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-xs text-slate-400 bg-[#0B1120]/60">
                    <th className="py-2.5 px-4 font-medium">ID</th>
                    <th className="py-2.5 px-4 font-medium">Test Case</th>
                    <th className="py-2.5 px-4 font-medium">Target</th>
                    <th className="py-2.5 px-4 font-medium">Expected</th>
                    <th className="py-2.5 px-4 font-medium">Verdict</th>
                    <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                    <th className="py-2.5 px-4 font-medium">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {filteredResults.map((item) => {
                    const isSelected = selectedCase?.id === item.id;
                    return (
                      <tr
                        key={item.id}
                        onClick={() =>
                          setSelectedCase(isSelected ? null : item)
                        }
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-slate-800/70'
                            : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                          {item.id}
                        </td>
                        <td className="py-2.5 px-4">
                          <div className="font-medium text-slate-200">
                            {item.name}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            {formatCategory(item.category)}
                          </div>
                        </td>
                        <td className="py-2.5 px-4 font-mono uppercase text-slate-400 whitespace-nowrap">
                          {item.target}
                        </td>
                        <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">
                          {item.expectedMalicious ? 'Malicious' : 'Benign'}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span
                            className={`inline-block px-2 py-0.5 rounded text-[11px] font-medium ${verdictSurfaceClass(
                              item.verdict,
                            )}`}
                          >
                            {item.verdict}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-200 whitespace-nowrap">
                          {item.riskScore}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          {item.passed ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              Pass ({item.outcome})
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-rose-400 font-medium">
                              <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              Fail ({item.outcome})
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {selectedCase && (
              <div className="p-5 border-t border-slate-800 bg-[#0B1120]/80 space-y-2.5">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-slate-100">
                    {selectedCase.id}: {selectedCase.name}
                  </span>
                  <button
                    type="button"
                    onClick={() => setSelectedCase(null)}
                    className="text-slate-400 hover:text-slate-200"
                  >
                    Close
                  </button>
                </div>
                <pre className="p-3 rounded-md bg-[#111827] border border-slate-800 text-xs font-mono text-slate-300 whitespace-pre-wrap break-all">
                  {selectedCase.payload}
                </pre>
                <p className="text-xs text-slate-300">{selectedCase.explanation}</p>
                <div className="text-xs text-slate-400">
                  Triggered Layers:{' '}
                  <span className="text-slate-200">
                    {selectedCase.layersTriggered.length > 0
                      ? selectedCase.layersTriggered.map(formatLayer).join(' · ')
                      : 'None'}
                  </span>
                </div>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
