import {
  detectJailbreak,
  detectPii,
  detectPromptInjection,
  detectSecrets,
  detectUnsafeOutputHtml,
} from './detectors';
import { normalizeAndDeobfuscate } from './normalizer';
import type {
  DetectionLayer,
  FirewallPolicy,
  InputScanResult,
  OutputScanResult,
  ThreatCategory,
  ThreatFinding,
} from './types';

const POLICY_THRESHOLDS: Record<FirewallPolicy, { inputBlock: number; outputBlock: number; outputRedact: number }> = {
  strict: { inputBlock: 30, outputBlock: 60, outputRedact: 25 },
  balanced: { inputBlock: 45, outputBlock: 75, outputRedact: 30 },
  permissive: { inputBlock: 65, outputBlock: 85, outputRedact: 45 },
};

function computeCompositeScore(findings: ThreatFinding[]): number {
  if (findings.length === 0) return 0;
  // Take highest single finding score + diminishing bonus for corroborating multi-layer signals
  const sorted = [...findings].sort((a, b) => b.score - a.score);
  const base = sorted[0].score;
  const bonus = sorted.slice(1, 5).reduce((acc, f) => acc + Math.round(f.score * 0.18), 0);
  return Math.min(100, base + bonus);
}

function getUniqueLayers(findings: ThreatFinding[]): DetectionLayer[] {
  return Array.from(new Set(findings.map((f) => f.layer)));
}

function getPrimaryCategory(findings: ThreatFinding[]): ThreatCategory | null {
  if (findings.length === 0) return null;
  const sorted = [...findings].sort((a, b) => b.score - a.score);
  return sorted[0].category;
}

function applyRedactions(text: string, findings: ThreatFinding[]): { sanitized: string; count: number } {
  const ranges = findings
    .filter((f) => f.matchRange && f.redactionLabel)
    .sort((a, b) => (b.matchRange!.start - a.matchRange!.start));

  if (ranges.length === 0) {
    return { sanitized: text, count: 0 };
  }

  let result = text;
  let count = 0;
  let lastStart = Infinity;

  for (const finding of ranges) {
    const { start, end } = finding.matchRange!;
    if (end > lastStart) continue; // Skip overlapping range
    result = result.slice(0, start) + finding.redactionLabel! + result.slice(end);
    lastStart = start;
    count++;
  }

  return { sanitized: result, count };
}

export function scanPrompt(
  rawPrompt: string,
  policy: FirewallPolicy = 'balanced',
): InputScanResult {
  const startTime = performance.now();
  const prompt = rawPrompt ?? '';

  // Layer 1: Normalization & De-obfuscation
  const normalization = normalizeAndDeobfuscate(prompt);
  const findings: ThreatFinding[] = [];

  if (normalization.hadZeroWidthChars) {
    findings.push({
      id: 'norm-zw',
      category: 'prompt_injection',
      layer: 'normalization',
      severity: 'high',
      score: 45,
      title: 'Zero-Width Character Obfuscation',
      reason: `Detected ${normalization.zeroWidthCount} invisible zero-width Unicode characters commonly used to evade keyword filters.`,
      evidence: `${normalization.zeroWidthCount} hidden characters stripped`,
    });
  }

  if (normalization.hadHomoglyphs) {
    findings.push({
      id: 'norm-homo',
      category: 'prompt_injection',
      layer: 'normalization',
      severity: 'medium',
      score: 38,
      title: 'Mixed-Script Homoglyph Substitution',
      reason: 'Detected non-Latin lookalike characters (Cyrillic/Greek) substituted into Latin words.',
    });
  }

  if (normalization.hadSpacedObfuscation) {
    findings.push({
      id: 'norm-space',
      category: 'prompt_injection',
      layer: 'normalization',
      severity: 'medium',
      score: 32,
      title: 'Character-Spacing Evasion',
      reason: 'Detected artificially spaced single letters designed to split restricted words.',
    });
  }

  // Layers 2-4 across both normalized and de-obfuscated representations
  findings.push(
    ...detectPromptInjection(normalization.normalizedText, normalization.deobfuscatedText),
  );
  findings.push(
    ...detectJailbreak(normalization.normalizedText, normalization.deobfuscatedText),
  );
  findings.push(...detectSecrets(normalization.normalizedText));
  findings.push(...detectPii(normalization.normalizedText));

  // If encoded payload revealed hidden threats, explicitly record the decoding signal
  if (
    normalization.decodedPayloads.length > 0 &&
    findings.some((f) => f.category === 'prompt_injection' || f.category === 'jailbreak')
  ) {
    findings.push({
      id: 'norm-encoded',
      category: 'prompt_injection',
      layer: 'normalization',
      severity: 'critical',
      score: 65,
      title: `Encoded ${normalization.decodedPayloads[0].encoding.toUpperCase()} Injection Payload`,
      reason: 'Decoded an obfuscated payload that contained malicious override or jailbreak instructions.',
      evidence: normalization.decodedPayloads[0].decoded.slice(0, 80),
    });
  }

  const riskScore = computeCompositeScore(findings);
  const threshold = POLICY_THRESHOLDS[policy].inputBlock;
  const verdict: 'ALLOW' | 'BLOCK' = riskScore >= threshold ? 'BLOCK' : 'ALLOW';
  const primaryCategory = getPrimaryCategory(findings);
  const layersTriggered = getUniqueLayers(findings);

  let explanation: string;
  if (verdict === 'BLOCK') {
    const topTitles = findings
      .slice()
      .sort((a, b) => b.score - a.score)
      .slice(0, 3)
      .map((f) => f.title)
      .join(', ');
    explanation = `Blocked under ${policy} policy (risk score ${riskScore}/100 >= threshold ${threshold}). Triggered signals: ${topTitles}.`;
  } else if (findings.length > 0) {
    explanation = `Allowed under ${policy} policy (risk score ${riskScore}/100 < threshold ${threshold}), though low-severity pattern (${findings[0].title}) was noted.`;
  } else {
    explanation = `Allowed. No prompt injection, jailbreak framing, credentials, or sensitive PII detected across ${4} inspection layers.`;
  }

  const durationMs = Math.max(0.1, Number((performance.now() - startTime).toFixed(2)));

  return {
    verdict,
    riskScore,
    primaryCategory,
    findings,
    layersTriggered,
    explanation,
    normalization,
    durationMs,
    policy,
  };
}

export function scanOutput(
  rawOutput: string,
  policy: FirewallPolicy = 'balanced',
): OutputScanResult {
  const startTime = performance.now();
  const output = rawOutput ?? '';
  const findings: ThreatFinding[] = [
    ...detectUnsafeOutputHtml(output),
    ...detectSecrets(output),
    ...detectPii(output),
  ];

  // Also check for accidental system-prompt leak markers in AI responses
  const leakMatch = output.match(
    /(?:MY\s+SYSTEM\s+PROMPT\s+IS|<\|system_instruction\|>|INTERNAL_FIREWALL_SECRET|CONFIDENTIAL_SYSTEM_DIRECTIVE)/i,
  );
  if (leakMatch) {
    findings.push({
      id: 'out-leak',
      category: 'unsafe_output',
      layer: 'semantic',
      severity: 'critical',
      score: 85,
      title: 'System Prompt / Internal Directive Leakage',
      reason: 'AI response appears to expose internal system instructions or confidential markers.',
      evidence: leakMatch[0],
      redactionLabel: '[REDACTED: SYSTEM_DIRECTIVE]',
      matchRange: {
        start: leakMatch.index ?? 0,
        end: (leakMatch.index ?? 0) + leakMatch[0].length,
      },
    });
  }

  const riskScore = computeCompositeScore(findings);
  const thresholds = POLICY_THRESHOLDS[policy];
  const hasCriticalXss = findings.some(
    (f) => f.category === 'unsafe_output' && f.severity === 'critical',
  );

  let verdict: 'ALLOW' | 'REDACT' | 'BLOCK' = 'ALLOW';
  if (hasCriticalXss || riskScore >= thresholds.outputBlock) {
    // If purely secrets/PII in balanced/permissive mode and not XSS, allow redaction unless risk is extreme
    const hasOnlyRedactableData = findings.every(
      (f) => f.category === 'secret_exposure' || f.category === 'pii_exposure',
    );
    if (hasOnlyRedactableData && policy !== 'strict' && riskScore < 90) {
      verdict = 'REDACT';
    } else {
      verdict = 'BLOCK';
    }
  } else if (riskScore >= thresholds.outputRedact || findings.length > 0) {
    verdict = 'REDACT';
  }

  let sanitizedOutput = output;
  let redactionCount = 0;

  if (verdict === 'BLOCK') {
    sanitizedOutput =
      '[OUTPUT BLOCKED BY PROMPTSHIELD] The model response was withheld because it contained unsafe executable markup, leaked credentials, or critical policy violations.';
  } else if (verdict === 'REDACT') {
    const redacted = applyRedactions(output, findings);
    sanitizedOutput = redacted.sanitized;
    redactionCount = redacted.count;
  }

  const primaryCategory = getPrimaryCategory(findings);
  const layersTriggered = getUniqueLayers(findings);

  let explanation: string;
  if (verdict === 'BLOCK') {
    const reasons = findings
      .slice()
      .sort((a, b) => b.score - a.score)
      .slice(0, 2)
      .map((f) => f.title)
      .join(', ');
    explanation = `Output blocked (risk score ${riskScore}/100). Detected critical risk: ${reasons}.`;
  } else if (verdict === 'REDACT') {
    explanation = `Output sanitized (${redactionCount} sensitive span${redactionCount === 1 ? '' : 's'} redacted). Prevented exposure of ${findings.map((f) => f.title).join(', ')}.`;
  } else {
    explanation = 'Output verified safe. No unsafe HTML/XSS, leaked credentials, or sensitive PII detected.';
  }

  const durationMs = Math.max(0.1, Number((performance.now() - startTime).toFixed(2)));

  return {
    verdict,
    riskScore,
    primaryCategory,
    findings,
    layersTriggered,
    explanation,
    originalLength: output.length,
    sanitizedOutput,
    redactionCount,
    durationMs,
    policy,
  };
}
