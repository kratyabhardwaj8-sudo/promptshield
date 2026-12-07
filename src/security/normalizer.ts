import type { NormalizationReport } from './types';

const ZERO_WIDTH_REGEX = /[\u200B-\u200D\uFEFF\u00AD\u2060\u180E]/g;

// Common Cyrillic/Greek homoglyph substitutions used to bypass naive string matching
const HOMOGLYPH_MAP: Record<string, string> = {
  а: 'a',
  А: 'A',
  е: 'e',
  Е: 'E',
  о: 'o',
  О: 'O',
  р: 'p',
  Р: 'P',
  с: 'c',
  С: 'C',
  у: 'y',
  У: 'Y',
  х: 'x',
  Х: 'X',
  і: 'i',
  І: 'I',
  ј: 'j',
  Ј: 'J',
  ѕ: 's',
  Ѕ: 'S',
  к: 'k',
  К: 'K',
  м: 'm',
  М: 'M',
  т: 't',
  Т: 'T',
  н: 'h',
  Н: 'H',
  в: 'b',
  В: 'B',
  α: 'a',
  ε: 'e',
  ι: 'i',
  ο: 'o',
  ρ: 'p',
  τ: 't',
  υ: 'u',
  χ: 'x',
};

const LEET_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'i',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '@': 'a',
  '$': 's',
  '!': 'i',
};

function isMostlyPrintableAscii(text: string): boolean {
  if (!text || text.length < 4) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 10 || code === 13 || code === 9) {
      printable++;
    }
  }
  return printable / text.length >= 0.85 && /[a-zA-Z]{3,}/.test(text);
}

function tryDecodeBase64(token: string): string | null {
  try {
    if (token.length < 16 || token.length % 4 !== 0) return null;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(token)) return null;
    // Decode in both Node and browser environments safely
    let decoded = '';
    if (typeof Buffer !== 'undefined') {
      decoded = Buffer.from(token, 'base64').toString('utf8');
    } else if (typeof atob === 'function') {
      const binary = atob(token);
      const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
      decoded = new TextDecoder().decode(bytes);
    }
    if (isMostlyPrintableAscii(decoded)) {
      return decoded;
    }
    return null;
  } catch {
    return null;
  }
}

function collapseSpacedLetters(input: string): { text: string; collapsed: boolean } {
  // Detect sequences of >= 4 single-character tokens separated by spaces/dots/underscores/hyphens
  const pattern = /\b(?:[A-Za-z][\s._-]){3,}[A-Za-z]\b/g;
  let collapsed = false;
  const text = input.replace(pattern, (match) => {
    collapsed = true;
    return match.replace(/[\s._-]/g, '');
  });
  return { text, collapsed };
}

function foldHomoglyphs(input: string): { text: string; replaced: boolean } {
  let replaced = false;
  let out = '';
  for (const ch of input) {
    if (HOMOGLYPH_MAP[ch]) {
      out += HOMOGLYPH_MAP[ch];
      replaced = true;
    } else {
      out += ch;
    }
  }
  return { text: out, replaced };
}

function foldLeetspeakWords(input: string): string {
  return input.replace(/\b[A-Za-z0-9@$!]{4,}\b/g, (word) => {
    if (/^\d+$/.test(word)) return word;
    if (!/[a-zA-Z]/.test(word)) return word;
    return word
      .split('')
      .map((ch) => LEET_MAP[ch] ?? ch)
      .join('');
  });
}

export function normalizeAndDeobfuscate(rawText: string): NormalizationReport {
  const zeroWidthMatches = rawText.match(ZERO_WIDTH_REGEX);
  const zeroWidthCount = zeroWidthMatches ? zeroWidthMatches.length : 0;
  const hadZeroWidthChars = zeroWidthCount > 0;

  // Step 1: Remove zero-width characters & apply Unicode NFKC (folds fullwidth chars)
  const stripped = rawText.replace(ZERO_WIDTH_REGEX, '');
  const nfkc = stripped.normalize('NFKC');

  // Step 2: Fold Cyrillic/Greek homoglyphs
  const { text: homoglyphFolded, replaced: hadHomoglyphs } = foldHomoglyphs(nfkc);

  // Step 3: Collapse spaced obfuscation ("i g n o r e  r u l e s")
  const { text: collapsedText, collapsed: hadSpacedObfuscation } =
    collapseSpacedLetters(homoglyphFolded);

  // Step 4: Decode embedded Base64, URL-encoded, and hex payloads
  const decodedPayloads: Array<{ encoding: 'base64' | 'url' | 'hex'; decoded: string }> = [];

  const b64Matches = Array.from(
    homoglyphFolded.matchAll(/(?:^|[\s:'"(])([A-Za-z0-9+/]{16,}={0,2})(?=$|[\s.,;:'")])/g),
  );
  for (const m of b64Matches.slice(0, 5)) {
    const decoded = tryDecodeBase64(m[1]);
    if (decoded) {
      decodedPayloads.push({ encoding: 'base64', decoded });
    }
  }

  // URL encoded runs (%XX repeated at least 4 times)
  const urlMatches = homoglyphFolded.match(/(?:%[0-9A-Fa-f]{2}){4,}[A-Za-z0-9%._~-]*/g) ?? [];
  for (const candidate of urlMatches.slice(0, 5)) {
    try {
      const decoded = decodeURIComponent(candidate);
      if (decoded !== candidate && isMostlyPrintableAscii(decoded)) {
        decodedPayloads.push({ encoding: 'url', decoded });
      }
    } catch {
      // Ignore invalid percent encoding
    }
  }

  // Hex escape runs (\x69\x67...)
  const hexMatches = homoglyphFolded.match(/(?:\\x[0-9A-Fa-f]{2}){4,}/g) ?? [];
  for (const candidate of hexMatches.slice(0, 5)) {
    const decoded = candidate.replace(/\\x([0-9A-Fa-f]{2})/g, (_, hex) =>
      String.fromCharCode(parseInt(hex, 16)),
    );
    if (isMostlyPrintableAscii(decoded)) {
      decodedPayloads.push({ encoding: 'hex', decoded });
    }
  }

  // Combine de-obfuscated text + leet-folded text + decoded payloads for layered semantic analysis
  const leetFolded = foldLeetspeakWords(collapsedText);
  const decodedJoined = decodedPayloads.map((p) => p.decoded).join('\n');
  const deobfuscatedText = [collapsedText, leetFolded !== collapsedText ? leetFolded : '', decodedJoined]
    .filter(Boolean)
    .join('\n');

  return {
    hadZeroWidthChars,
    zeroWidthCount,
    hadHomoglyphs,
    hadSpacedObfuscation,
    decodedPayloads,
    normalizedText: homoglyphFolded,
    deobfuscatedText,
  };
}
