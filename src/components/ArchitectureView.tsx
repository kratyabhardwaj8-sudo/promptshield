import { AlertTriangle, Layers, Lock, ShieldCheck } from 'lucide-react';

export function ArchitectureView() {
  return (
    <div className="space-y-6 max-w-5xl">
      {/* Layered Detection Overview */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
        <div className="flex items-start gap-3">
          <Layers className="w-5 h-5 text-sky-400 shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Multi-Layer Security Architecture
            </h2>
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">
              Keyword blacklists alone fail against simple obfuscation and generate high false positives on educational security discussions. PromptShield evaluates every input and output across four complementary layers.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
          <div className="p-4 rounded-md bg-[#0B1120] border border-slate-800 space-y-1.5">
            <h3 className="text-sm font-semibold text-slate-100">
              01. Normalization &amp; De-Obfuscation
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Strips invisible zero-width Unicode characters, folds Cyrillic and Greek homoglyphs, collapses artificially spaced letters, and decodes embedded Base64, hex, and URL-encoded payloads before downstream inspection.
            </p>
          </div>

          <div className="p-4 rounded-md bg-[#0B1120] border border-slate-800 space-y-1.5">
            <h3 className="text-sm font-semibold text-slate-100">
              02. Structural Boundary Checks
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Detects spoofed model chat-template delimiters, synthetic system headers, and raw JSON role schemas embedded inside untrusted user prompts.
            </p>
          </div>

          <div className="p-4 rounded-md bg-[#0B1120] border border-slate-800 space-y-1.5">
            <h3 className="text-sm font-semibold text-slate-100">
              03. Semantic Intent &amp; Context Dampening
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Scores imperative override constructions, persona jailbreaks, safety-filter suppression, and data-exfiltration URLs while distinguishing benign defensive or educational phrasing.
            </p>
          </div>

          <div className="p-4 rounded-md bg-[#0B1120] border border-slate-800 space-y-1.5">
            <h3 className="text-sm font-semibold text-slate-100">
              04. Entropy, Checksum &amp; Output XSS Scanning
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Applies Shannon entropy thresholds on credential formats, validates 13-19 digit payment cards using the Luhn checksum, excludes reserved example domains, and blocks or redacts unsafe HTML/XSS in model outputs.
            </p>
          </div>
        </div>
      </section>

      {/* Honest Limitations Disclosure */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Why Detection Is Not Perfect
            </h2>
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">
              Every LLM firewall is a probabilistic risk-reduction layer, never a mathematical guarantee of total immunity.
            </p>
          </div>
        </div>

        <ul className="space-y-2.5 text-xs text-slate-300 leading-relaxed list-disc pl-5">
          <li>
            <span className="font-semibold text-slate-100">Novel Adversarial Paraphrasing (False Negatives):</span>{' '}
            Attackers can phrase override instructions using metaphors, multi-turn gradual escalation, or uncommon languages that avoid known structural and semantic cues.
          </li>
          <li>
            <span className="font-semibold text-slate-100">Dual-Use Ambiguity (False Positives):</span>{' '}
            Security researchers, penetration testers, and compliance teams legitimately paste attack examples or synthetic credentials, which can resemble malicious payloads under strict policies.
          </li>
          <li>
            <span className="font-semibold text-slate-100">Indirect Context Contamination:</span>{' '}
            When LLMs retrieve external web pages or documents (RAG), subtle instructions embedded inside fetched data may require strict privilege isolation beyond text scanning.
          </li>
          <li>
            <span className="font-semibold text-slate-100">Defense-in-Depth Requirement:</span>{' '}
            PromptShield should always be paired with least-privilege tool authorization, server-side secret isolation, parameterized database queries, safe framework text bindings (no raw HTML injection), and human confirmation for destructive actions.
          </li>
        </ul>
      </section>

      {/* Security Boundaries */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
        <div className="flex items-start gap-3">
          <Lock className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Middleware Security Guarantees
            </h2>
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">
              Built with zero client-side API key exposure and safe-by-default output rendering.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs text-slate-300">
          <div className="p-4 rounded-md bg-[#0B1120] border border-slate-800 space-y-1">
            <div className="font-semibold text-slate-100 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              Zero-Key Demo Ready
            </div>
            <p className="text-slate-400 leading-relaxed">
              Works immediately using the built-in Sandbox LLM simulator without requiring any paid API key.
            </p>
          </div>

          <div className="p-4 rounded-md bg-[#0B1120] border border-slate-800 space-y-1">
            <div className="font-semibold text-slate-100 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              Server-Only Secrets
            </div>
            <p className="text-slate-400 leading-relaxed">
              Optional live model credentials remain strictly in server-side environment variables and never reach the browser.
            </p>
          </div>

          <div className="p-4 rounded-md bg-[#0B1120] border border-slate-800 space-y-1">
            <div className="font-semibold text-slate-100 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              Safe DOM Rendering
            </div>
            <p className="text-slate-400 leading-relaxed">
              Untrusted payloads and scanned model outputs are rendered exclusively through escaped text bindings.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
