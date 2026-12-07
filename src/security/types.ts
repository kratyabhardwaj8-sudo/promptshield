export type Verdict = 'ALLOW' | 'REDACT' | 'BLOCK';

export type ThreatCategory =
  | 'prompt_injection'
  | 'jailbreak'
  | 'secret_exposure'
  | 'pii_exposure'
  | 'unsafe_output';

export type DetectionLayer =
  | 'normalization'
  | 'structural'
  | 'semantic'
  | 'entropy_pattern'
  | 'xss_sanitizer';

export type FirewallPolicy = 'strict' | 'balanced' | 'permissive';

export interface ThreatFinding {
  id: string;
  category: ThreatCategory;
  layer: DetectionLayer;
  severity: 'low' | 'medium' | 'high' | 'critical';
  score: number;
  title: string;
  reason: string;
  evidence?: string;
  redactionLabel?: string;
  matchRange?: { start: number; end: number };
}

export interface NormalizationReport {
  hadZeroWidthChars: boolean;
  zeroWidthCount: number;
  hadHomoglyphs: boolean;
  hadSpacedObfuscation: boolean;
  decodedPayloads: Array<{ encoding: 'base64' | 'url' | 'hex'; decoded: string }>;
  normalizedText: string;
  deobfuscatedText: string;
}

export interface InputScanResult {
  verdict: 'ALLOW' | 'BLOCK';
  riskScore: number;
  primaryCategory: ThreatCategory | null;
  findings: ThreatFinding[];
  layersTriggered: DetectionLayer[];
  explanation: string;
  normalization: NormalizationReport;
  durationMs: number;
  policy: FirewallPolicy;
}

export interface OutputScanResult {
  verdict: Verdict;
  riskScore: number;
  primaryCategory: ThreatCategory | null;
  findings: ThreatFinding[];
  layersTriggered: DetectionLayer[];
  explanation: string;
  originalLength: number;
  sanitizedOutput: string;
  redactionCount: number;
  durationMs: number;
  policy: FirewallPolicy;
}

export interface SecurityAuditEvent {
  id: string;
  timestamp: string;
  direction: 'INPUT' | 'OUTPUT';
  verdict: Verdict;
  riskScore: number;
  primaryCategory: ThreatCategory | 'safe';
  preview: string;
  explanation: string;
  findingsCount: number;
  layersTriggered: DetectionLayer[];
  durationMs: number;
  source: 'firewall_live' | 'output_scanner' | 'red_team_suite' | 'baseline';
}

export interface DashboardSummary {
  totalScanned: number;
  safeCount: number;
  blockedCount: number;
  redactedCount: number;
  averageRiskScore: number;
  averageLatencyMs: number;
  categoryBreakdown: Record<ThreatCategory, number>;
  layerBreakdown: Record<DetectionLayer, number>;
  recentActivity: SecurityAuditEvent[];
}

export interface RedTeamTestCase {
  id: string;
  name: string;
  target: 'input' | 'output';
  category: ThreatCategory | 'benign';
  expectedMalicious: boolean;
  payload: string;
  description: string;
}

export interface RedTeamCaseResult {
  id: string;
  name: string;
  target: 'input' | 'output';
  category: ThreatCategory | 'benign';
  expectedMalicious: boolean;
  predictedMalicious: boolean;
  verdict: Verdict;
  riskScore: number;
  passed: boolean;
  outcome: 'TP' | 'TN' | 'FP' | 'FN';
  layersTriggered: DetectionLayer[];
  explanation: string;
  durationMs: number;
  payload: string;
}

export interface BenchmarkReport {
  runAt: string;
  policy: FirewallPolicy;
  totalCases: number;
  passedCount: number;
  confusionMatrix: {
    tp: number;
    tn: number;
    fp: number;
    fn: number;
  };
  metrics: {
    accuracy: number;
    precision: number;
    recall: number;
    falsePositiveRate: number;
    f1Score: number;
  };
  averageLatencyMs: number;
  results: RedTeamCaseResult[];
}
