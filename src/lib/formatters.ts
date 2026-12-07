import type { DetectionLayer, ThreatCategory, Verdict } from '../security/types';

export function formatCategory(category: ThreatCategory | 'safe' | 'benign'): string {
  switch (category) {
    case 'prompt_injection':
      return 'Prompt Injection';
    case 'jailbreak':
      return 'Jailbreak Attempt';
    case 'secret_exposure':
      return 'Secret / API Key';
    case 'pii_exposure':
      return 'Personal Info (PII)';
    case 'unsafe_output':
      return 'Unsafe Output / XSS';
    case 'benign':
      return 'Benign';
    case 'safe':
    default:
      return 'Safe';
  }
}

export function formatLayer(layer: DetectionLayer): string {
  switch (layer) {
    case 'normalization':
      return 'Normalization & De-obfuscation';
    case 'structural':
      return 'Structural Boundary';
    case 'semantic':
      return 'Semantic Intent';
    case 'entropy_pattern':
      return 'Entropy & Checksum';
    case 'xss_sanitizer':
      return 'Output XSS Scanner';
  }
}

export function formatTimestamp(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return iso;
  }
}

export function verdictTextClass(verdict: Verdict): string {
  switch (verdict) {
    case 'ALLOW':
      return 'text-emerald-400';
    case 'REDACT':
      return 'text-amber-400';
    case 'BLOCK':
      return 'text-rose-400';
  }
}

export function verdictSurfaceClass(verdict: Verdict): string {
  switch (verdict) {
    case 'ALLOW':
      return 'bg-emerald-500/10 text-emerald-300 border border-emerald-500/30';
    case 'REDACT':
      return 'bg-amber-500/10 text-amber-300 border border-amber-500/30';
    case 'BLOCK':
      return 'bg-rose-500/10 text-rose-300 border border-rose-500/30';
  }
}

export function downloadJson(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
