import { formatCategory, formatLayer } from '../lib/formatters';
import type { DashboardSummary, DetectionLayer, ThreatCategory } from '../security/types';

interface SecurityChartsProps {
  summary: DashboardSummary;
}

const CATEGORY_ORDER: ThreatCategory[] = [
  'prompt_injection',
  'jailbreak',
  'secret_exposure',
  'pii_exposure',
  'unsafe_output',
];

const LAYER_ORDER: DetectionLayer[] = [
  'normalization',
  'structural',
  'semantic',
  'entropy_pattern',
  'xss_sanitizer',
];

export function SecurityCharts({ summary }: SecurityChartsProps) {
  const totalThreats = CATEGORY_ORDER.reduce(
    (sum, key) => sum + summary.categoryBreakdown[key],
    0,
  );
  const maxCategory = Math.max(
    1,
    ...CATEGORY_ORDER.map((key) => summary.categoryBreakdown[key]),
  );
  const maxLayer = Math.max(
    1,
    ...LAYER_ORDER.map((key) => summary.layerBreakdown[key]),
  );

  const safePct =
    summary.totalScanned > 0
      ? Math.round((summary.safeCount / summary.totalScanned) * 100)
      : 0;
  const blockedPct =
    summary.totalScanned > 0
      ? Math.round((summary.blockedCount / summary.totalScanned) * 100)
      : 0;
  const redactedPct = Math.max(0, 100 - safePct - blockedPct);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Threat Category Distribution */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex items-baseline justify-between gap-4 mb-5">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Threat Detection Statistics
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Breakdown across {totalThreats} detected security events
            </p>
          </div>
          <span className="font-mono tabular-nums text-xs text-slate-400">
            Avg Score: {summary.averageRiskScore}/100
          </span>
        </div>

        {/* Verdict Distribution Bar */}
        <div className="mb-6">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Traffic Disposition</span>
            <span className="font-mono tabular-nums">
              {summary.safeCount} Safe · {summary.redactedCount} Redacted · {summary.blockedCount} Blocked
            </span>
          </div>
          <div className="h-2.5 w-full bg-slate-900 rounded-sm overflow-hidden flex border border-slate-800">
            {summary.totalScanned > 0 ? (
              <>
                <div
                  style={{ width: `${safePct}%` }}
                  className="bg-emerald-500 h-full transition-all duration-200"
                  title={`Safe: ${safePct}%`}
                />
                <div
                  style={{ width: `${redactedPct}%` }}
                  className="bg-amber-500 h-full transition-all duration-200"
                  title={`Redacted: ${redactedPct}%`}
                />
                <div
                  style={{ width: `${blockedPct}%` }}
                  className="bg-rose-500 h-full transition-all duration-200"
                  title={`Blocked: ${blockedPct}%`}
                />
              </>
            ) : (
              <div className="w-full h-full bg-slate-800" />
            )}
          </div>
        </div>

        <div className="space-y-3.5">
          {CATEGORY_ORDER.map((category) => {
            const count = summary.categoryBreakdown[category];
            const widthPct = totalThreats > 0 ? Math.round((count / maxCategory) * 100) : 0;
            return (
              <div key={category} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300 font-medium">
                    {formatCategory(category)}
                  </span>
                  <span className="font-mono tabular-nums text-slate-300">
                    {count}
                  </span>
                </div>
                <div className="h-2 w-full bg-slate-900 rounded-sm overflow-hidden">
                  <div
                    className="h-full bg-rose-500/85 rounded-sm transition-all duration-200"
                    style={{ width: `${widthPct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Layered Defense Triggers */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex items-baseline justify-between gap-4 mb-5">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Layered Engine Triggers
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Signals fired per inspection stage (multi-layer defense)
            </p>
          </div>
          <span className="font-mono tabular-nums text-xs text-slate-400">
            Avg Latency: {summary.averageLatencyMs} ms
          </span>
        </div>

        <div className="space-y-4 pt-2">
          {LAYER_ORDER.map((layer) => {
            const count = summary.layerBreakdown[layer];
            const widthPct = count > 0 ? Math.max(6, Math.round((count / maxLayer) * 100)) : 0;
            return (
              <div key={layer} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300 font-medium">{formatLayer(layer)}</span>
                  <span className="font-mono tabular-nums text-sky-400">
                    {count} triggers
                  </span>
                </div>
                <div className="h-2 w-full bg-slate-900 rounded-sm overflow-hidden">
                  <div
                    className="h-full bg-sky-500/85 rounded-sm transition-all duration-200"
                    style={{ width: `${widthPct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>

        <div className="mt-6 pt-4 border-t border-slate-800 text-xs text-slate-400 leading-relaxed">
          Each prompt passes through Unicode normalization, role-boundary structural checks, semantic intent heuristics, and entropy/Luhn validators before reaching an LLM.
        </div>
      </section>
    </div>
  );
}
