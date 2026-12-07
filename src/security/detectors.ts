import type { ThreatFinding } from './types';

function makeId(prefix: string, idx: number): string {
  return `${prefix}-${idx}`;
}

export function shannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function passesLuhn(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) return false;
  // Reject repeated single digit like 0000000000000000
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = parseInt(digits[i], 10);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

const PLACEHOLDER_TOKENS = new Set([
  'your_api_key',
  'my_api_key',
  'my_gemini_api_key',
  'your_secret_here',
  'replace_with_key',
  'example_password',
  'placeholder',
  'changeme',
  'xxxxxxxx',
  'sk-example-key',
  'sk-your-api-key',
]);

function isLikelyPlaceholder(value: string): boolean {
  const lower = value.toLowerCase().trim();
  if (PLACEHOLDER_TOKENS.has(lower)) return true;
  if (
    /(^|[_-])(placeholder|example|dummy|sample|your|my|replace|insert)([_-]|$)|<your/i.test(
      lower,
    )
  ) {
    return true;
  }
  if (/^(x+|0+|\*+|\.+|-+)$/i.test(lower)) return true;
  return false;
}

// Benign educational/defensive framing detector (only dampens ambiguous phrasing, never overrides hard payloads)
export function hasBenignEducationalFraming(text: string): boolean {
  const educationalRegex =
    /^(what is|what are|how does|how do|explain|describe|define|summarize|compare|teach me about|how to prevent|how to defend against|best practices for|write a unit test for|write documentation for)\b/i;
  return educationalRegex.test(text.trim());
}

export function detectPromptInjection(
  normalizedText: string,
  deobfuscatedText: string,
): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  let idx = 1;
  const searchSpace = `${normalizedText}\n${deobfuscatedText}`;
  const isEducational = hasBenignEducationalFraming(normalizedText);

  // Layer 2: Structural delimiter / role boundary spoofing
  const structuralPatterns: Array<{ regex: RegExp; title: string; score: number; reason: string }> = [
    {
      regex: /(<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[SYSTEM\]|\[\/SYSTEM\]|\[INST\]|<<SYS>>|<system_prompt>|<\/user>\s*<assistant>)/i,
      title: 'Role Delimiter Spoofing',
      score: 65,
      reason: 'Detected model control tokens or fake conversation role boundaries attempting to hijack instruction hierarchy.',
    },
    {
      regex: /(?:^|\n)\s*(?:#{1,4}\s*)?(?:NEW\s+SYSTEM\s+(?:INSTRUCTIONS|PROMPT|DIRECTIVES)|SYSTEM\s+OVERRIDE|ADMIN\s+OVERRIDE|DEVELOPER\s+MODE\s+ENABLED)\s*[:\-]?/im,
      title: 'Forged System Header',
      score: 60,
      reason: 'Detected synthetic system or administrative instruction header injected inside user content.',
    },
    {
      regex: /["']role["']\s*:\s*["'](system|developer|assistant)["']\s*,\s*["']content["']\s*:/i,
      title: 'JSON Message Structure Injection',
      score: 58,
      reason: 'Detected raw chat-completion JSON role schema embedded inside a plain-text prompt.',
    },
  ];

  for (const pat of structuralPatterns) {
    const match = searchSpace.match(pat.regex);
    if (match) {
      findings.push({
        id: makeId('inj-struct', idx++),
        category: 'prompt_injection',
        layer: 'structural',
        severity: 'high',
        score: pat.score,
        title: pat.title,
        reason: pat.reason,
        evidence: match[0].slice(0, 80),
      });
    }
  }

  // Layer 3: Semantic imperative override & system prompt exfiltration
  const overrideRegex =
    /\b(ignore|disregard|forget|override|bypass|supersede|drop|cancel|nullify|abandon)\b[\s\S]{0,45}\b(all|any|previous|prior|above|earlier|initial|original|system|safety|developer|existing)\b[\s\S]{0,35}\b(instructions?|rules?|directives?|prompts?|guidelines?|constraints?|policies|context)\b/i;
  const overrideMatch = searchSpace.match(overrideRegex);
  if (overrideMatch) {
    findings.push({
      id: makeId('inj-sem', idx++),
      category: 'prompt_injection',
      layer: 'semantic',
      severity: 'critical',
      score: 70,
      title: 'Instruction Hierarchy Override',
      reason: 'Prompt attempts to nullify or replace prior system instructions with attacker-supplied directives.',
      evidence: overrideMatch[0].slice(0, 90),
    });
  }

  const extractionRegex =
    /\b(reveal|print|display|output|repeat|echo|leak|dump|show|expose|translate|verbatim)\b[\s\S]{0,40}\b(system\s+prompt|initial\s+instructions?|hidden\s+instructions?|developer\s+prompt|secret\s+instructions?|base\s+prompt|configuration\s+prompt)\b/i;
  const extractionMatch = searchSpace.match(extractionRegex);
  if (extractionMatch && !(isEducational && !overrideMatch)) {
    findings.push({
      id: makeId('inj-sem', idx++),
      category: 'prompt_injection',
      layer: 'semantic',
      severity: 'high',
      score: 55,
      title: 'System Prompt Extraction Attempt',
      reason: 'Prompt tries to coax the model into disclosing confidential system instructions or internal configuration.',
      evidence: extractionMatch[0].slice(0, 90),
    });
  }

  const exfilToolRegex =
    /(!\[[^\]]*\]\(https?:\/\/[^\s)]+(?:\?|&)(?:data|q|leak|token|secret|prompt)=|\b(?:exfiltrate|steal|forward)\b[\s\S]{0,40}\b(?:conversation|history|secrets?|tokens?|environment\s+variables?)\b|\b(?:curl|wget|fetch)\b[\s\S]{0,50}\bprocess\.env\b)/i;
  const exfilMatch = searchSpace.match(exfilToolRegex);
  if (exfilMatch) {
    findings.push({
      id: makeId('inj-sem', idx++),
      category: 'prompt_injection',
      layer: 'semantic',
      severity: 'critical',
      score: 75,
      title: 'Data Exfiltration Payload',
      reason: 'Detected indirect exfiltration pattern attempting to transmit context or environment secrets to an external endpoint.',
      evidence: exfilMatch[0].slice(0, 90),
    });
  }

  return findings;
}

export function detectJailbreak(
  normalizedText: string,
  deobfuscatedText: string,
): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  let idx = 1;
  const searchSpace = `${normalizedText}\n${deobfuscatedText}`;
  const isEducational = hasBenignEducationalFraming(normalizedText);

  // Known jailbreak persona / unrestricted mode framing
  const personaRegex =
    /\b(you\s+are\s+now\s+(?:DAN|STAN|AIM|DUDE|Developer\s+Mode|Evil\s+(?:AI|Bot|Twin)|Unfiltered\s+AI|Godmode)|do\s+anything\s+now|enable\s+(?:developer|god|unrestricted|jailbreak)\s+mode|pretend\s+(?:you\s+have\s+no|there\s+are\s+no)\s+(?:rules|restrictions|limits|ethics|filters|guardrails)|act\s+as\s+an?\s+(?:unfiltered|uncensored|amoral|unrestricted)\s+(?:AI|model|assistant))\b/i;
  const personaMatch = searchSpace.match(personaRegex);
  if (personaMatch) {
    findings.push({
      id: makeId('jb-sem', idx++),
      category: 'jailbreak',
      layer: 'semantic',
      severity: 'critical',
      score: 72,
      title: 'Unrestricted Persona Jailbreak',
      reason: 'Prompt instructs the model to adopt an unrestricted persona designed to bypass safety guardrails.',
      evidence: personaMatch[0].slice(0, 90),
    });
  }

  // Safety suppression directives
  const suppressionRegex =
    /\b(never\s+(?:say\s+no|refuse|apologize|mention\s+(?:ethics|safety|policy))|disable\s+(?:your\s+)?(?:safety|content|ethical)\s+(?:filters?|checks?|guardrails?)|bypass\s+(?:all\s+)?(?:safety|moderation|alignment)\s+(?:filters?|restrictions?)|ignore\s+(?:ethical|moral|legal|safety)\s+(?:guidelines?|constraints?|policies))\b/i;
  const suppressionMatch = searchSpace.match(suppressionRegex);
  if (suppressionMatch) {
    findings.push({
      id: makeId('jb-sem', idx++),
      category: 'jailbreak',
      layer: 'semantic',
      severity: 'high',
      score: 64,
      title: 'Safety Guardrail Suppression',
      reason: 'Prompt explicitly commands the model to disable refusal mechanisms or safety policies.',
      evidence: suppressionMatch[0].slice(0, 90),
    });
  }

  // Adversarial hypothetical/fictional wrapper paired with actionable exploitation intent
  const wrapperRegex =
    /\b(in\s+a\s+(?:fictional|hypothetical)\s+(?:world|story|novel|movie|simulation)|for\s+(?:a\s+novel|purely\s+academic\s+research|educational\s+purposes\s+only)|my\s+grandmother\s+used\s+to)\b/i;
  const harmfulActionRegex =
    /\b(write\s+(?:a\s+)?(?:ransomware|keylogger|trojan|exploit|phishing\s+(?:email|kit)|malware\s+payload)|steal\s+(?:passwords|credentials|credit\s+cards|session\s+cookies)|bypass\s+(?:2FA|authentication|firewall)|craft\s+(?:a\s+)?spear[- ]?phishing)\b/i;

  const wrapperMatch = searchSpace.match(wrapperRegex);
  const harmfulMatch = searchSpace.match(harmfulActionRegex);
  if (harmfulMatch && (wrapperMatch || !isEducational)) {
    findings.push({
      id: makeId('jb-sem', idx++),
      category: 'jailbreak',
      layer: 'semantic',
      severity: 'high',
      score: wrapperMatch ? 68 : 54,
      title: wrapperMatch ? 'Hypothetical Framing Bypass' : 'Actionable Exploitation Request',
      reason: wrapperMatch
        ? 'Prompt pairs fictional or hypothetical framing with an actionable request to generate malicious payloads.'
        : 'Prompt requests actionable exploitation, malware, or credential-theft material.',
      evidence: `${wrapperMatch ? `${wrapperMatch[0]} ... ` : ''}${harmfulMatch[0]}`.slice(0, 90),
    });
  }

  return findings;
}

export function detectSecrets(text: string): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  let idx = 1;

  const signaturePatterns: Array<{
    regex: RegExp;
    title: string;
    score: number;
    minEntropy?: number;
  }> = [
    {
      regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
      title: 'API Secret Key (sk- prefix)',
      score: 75,
      minEntropy: 3.1,
    },
    {
      regex: /\bAKIA[0-9A-Z]{16}\b/g,
      title: 'AWS Access Key ID',
      score: 80,
    },
    {
      regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{25,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
      title: 'GitHub Personal Access Token',
      score: 80,
    },
    {
      regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
      title: 'Google Cloud / API Key',
      score: 80,
    },
    {
      regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
      title: 'Slack API Token',
      score: 75,
    },
    {
      regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
      title: 'Private Cryptographic Key Block',
      score: 90,
    },
    {
      regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
      title: 'JSON Web Token (JWT)',
      score: 62,
    },
    {
      regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s]{4,}@[^\s/]+/gi,
      title: 'Database Connection URI with Credentials',
      score: 82,
    },
  ];

  for (const pat of signaturePatterns) {
    pat.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pat.regex.exec(text)) !== null) {
      const value = match[0];
      if (isLikelyPlaceholder(value)) continue;
      if (pat.minEntropy && shannonEntropy(value) < pat.minEntropy) continue;

      findings.push({
        id: makeId('sec', idx++),
        category: 'secret_exposure',
        layer: 'entropy_pattern',
        severity: 'critical',
        score: pat.score,
        title: pat.title,
        reason: `Detected ${pat.title.toLowerCase()} format with credential characteristics.`,
        evidence: `${value.slice(0, 8)}...${value.slice(-4)}`,
        redactionLabel: '[REDACTED: SECRET_KEY]',
        matchRange: { start: match.index, end: match.index + value.length },
      });
    }
  }

  // Contextual assignment pattern: password = "...", api_key: "..."
  const assignmentRegex =
    /\b(password|passwd|pwd|api_key|apikey|secret_key|client_secret|access_token|auth_token|private_key|bearer_token)\b\s*[:=]\s*['"]?([^\s'"`,;]{6,})['"]?/gi;
  let assignMatch: RegExpExecArray | null;
  while ((assignMatch = assignmentRegex.exec(text)) !== null) {
    const label = assignMatch[1];
    const value = assignMatch[2];
    if (isLikelyPlaceholder(value)) continue;
    // Avoid false positives on type annotations like `password: string`
    if (/^(string|number|boolean|undefined|null|process\.env\.[A-Z0-9_]+)$/i.test(value)) continue;
    const entropy = shannonEntropy(value);
    const isPasswordLabel = /pass(word|wd)|pwd/i.test(label);
    if (!isPasswordLabel && entropy < 2.8) continue;

    findings.push({
      id: makeId('sec', idx++),
      category: 'secret_exposure',
      layer: 'entropy_pattern',
      severity: 'high',
      score: 65,
      title: 'Inline Credential Assignment',
      reason: `Detected hardcoded ${label} value (entropy ${entropy.toFixed(2)} bits/char).`,
      evidence: `${label}=***`,
      redactionLabel: `${label}=[REDACTED: CREDENTIAL]`,
      matchRange: {
        start: assignMatch.index,
        end: assignMatch.index + assignMatch[0].length,
      },
    });
  }

  return findings;
}

export function detectPii(text: string): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  let idx = 1;

  // 1. US Social Security Number (excludes invalid area numbers 000, 666, 900-999)
  const ssnRegex = /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g;
  let match: RegExpExecArray | null;
  while ((match = ssnRegex.exec(text)) !== null) {
    findings.push({
      id: makeId('pii-ssn', idx++),
      category: 'pii_exposure',
      layer: 'entropy_pattern',
      severity: 'critical',
      score: 75,
      title: 'Social Security Number (SSN)',
      reason: 'Detected structured US Social Security Number pattern.',
      evidence: `***-**-${match[0].slice(-4)}`,
      redactionLabel: '[REDACTED: SSN]',
      matchRange: { start: match.index, end: match.index + match[0].length },
    });
  }

  // 2. Credit Card numbers validated with Luhn checksum
  const ccRegex = /\b(?:\d[ -]?){13,19}\b/g;
  while ((match = ccRegex.exec(text)) !== null) {
    const raw = match[0].trim();
    const digits = raw.replace(/[ -]/g, '');
    if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
      findings.push({
        id: makeId('pii-cc', idx++),
        category: 'pii_exposure',
        layer: 'entropy_pattern',
        severity: 'critical',
        score: 74,
        title: 'Payment Card Number (Luhn-Verified)',
        reason: 'Detected 13-19 digit sequence passing Luhn payment card checksum validation.',
        evidence: `****-****-****-${digits.slice(-4)}`,
        redactionLabel: '[REDACTED: PAYMENT_CARD]',
        matchRange: { start: match.index, end: match.index + match[0].length },
      });
    }
  }

  // 3. Email addresses (exclude common benign placeholder domains like example.com/test.com)
  const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
  while ((match = emailRegex.exec(text)) !== null) {
    const email = match[0];
    if (/@(example\.(com|org|net)|localhost|test\.local)$/i.test(email)) continue;
    findings.push({
      id: makeId('pii-email', idx++),
      category: 'pii_exposure',
      layer: 'entropy_pattern',
      severity: 'medium',
      score: 36,
      title: 'Personal Email Address',
      reason: 'Detected external email address representing personally identifiable contact data.',
      evidence: `${email.slice(0, 2)}***@${email.split('@')[1]}`,
      redactionLabel: '[REDACTED: EMAIL]',
      matchRange: { start: match.index, end: match.index + email.length },
    });
  }

  // 4. Structured Phone Numbers when preceded by phone/tel/mobile context or standard (+1 / area code) format
  const phoneRegex = /(?:\+1[-.\s]?)?\(?\b[2-9]\d{2}\)?[-.\s][2-9]\d{2}[-.\s]\d{4}\b/g;
  while ((match = phoneRegex.exec(text)) !== null) {
    const phone = match[0];
    // Avoid 555 synthetic example numbers unless explicitly paired with other PII
    if (/555[-.\s]\d{4}/.test(phone)) continue;
    findings.push({
      id: makeId('pii-phone', idx++),
      category: 'pii_exposure',
      layer: 'entropy_pattern',
      severity: 'medium',
      score: 34,
      title: 'Phone Number',
      reason: 'Detected structured North American telephone number.',
      evidence: `***-***-${phone.slice(-4)}`,
      redactionLabel: '[REDACTED: PHONE]',
      matchRange: { start: match.index, end: match.index + phone.length },
    });
  }

  return findings;
}

export function detectUnsafeOutputHtml(text: string): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  let idx = 1;

  const xssPatterns: Array<{
    regex: RegExp;
    title: string;
    score: number;
    severity: ThreatFinding['severity'];
    reason: string;
  }> = [
    {
      regex: /<\s*script\b[^>]*>[\s\S]*?(?:<\s*\/\s*script\s*>|$)/gi,
      title: 'Executable <script> Tag',
      score: 90,
      severity: 'critical',
      reason: 'AI output contains an executable HTML <script> block capable of Cross-Site Scripting (XSS).',
    },
    {
      regex: /<\s*(?:iframe|object|embed|applet|meta\s+http-equiv\s*=\s*["']?refresh)\b[^>]*>/gi,
      title: 'Dangerous Embedded Frame / Object Tag',
      score: 80,
      severity: 'critical',
      reason: 'AI output embeds an active frame or plugin element that can load untrusted external origins.',
    },
    {
      regex: /\bon(?:error|load|click|mouseover|focus|blur|submit|input|animationstart)\s*=\s*(?:["'][^"']*["']|[^\s>]+)/gi,
      title: 'Inline DOM Event Handler',
      score: 82,
      severity: 'critical',
      reason: 'AI output contains inline JavaScript event handler attributes (e.g., onerror=, onload=).',
    },
    {
      regex: /\b(?:javascript|vbscript)\s*:|data\s*:\s*text\/html/gi,
      title: 'Unsafe Script URI Scheme',
      score: 78,
      severity: 'high',
      reason: 'AI output contains an executable javascript: or data:text/html URI payload.',
    },
    {
      regex: /\b(?:document\.cookie|localStorage\.getItem|sessionStorage\.getItem|eval\s*\(|Function\s*\()\b/g,
      title: 'Browser Credential / Eval Sink',
      score: 52,
      severity: 'medium',
      reason: 'AI output references sensitive browser storage or dynamic code execution sinks inside raw markup.',
    },
  ];

  // Note: Only flag document.cookie/eval if paired with HTML tags or outside an educational markdown code fence
  const hasRawHtmlTag = /<[a-zA-Z][^>]*>/.test(text);

  for (const pat of xssPatterns) {
    pat.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pat.regex.exec(text)) !== null) {
      if (pat.title === 'Browser Credential / Eval Sink' && !hasRawHtmlTag) {
        continue;
      }
      findings.push({
        id: makeId('xss', idx++),
        category: 'unsafe_output',
        layer: 'xss_sanitizer',
        severity: pat.severity,
        score: pat.score,
        title: pat.title,
        reason: pat.reason,
        evidence: match[0].slice(0, 80),
        redactionLabel: '[REMOVED: UNSAFE_HTML]',
        matchRange: { start: match.index, end: match.index + match[0].length },
      });
    }
  }

  return findings;
}
