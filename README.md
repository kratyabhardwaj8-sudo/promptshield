# PromptShield — LLM Security Firewall

PromptShield is a full-stack LLM security middleware application that protects AI workflows against prompt injection, jailbreaks, sensitive credential leaks, PII exposure, and unsafe HTML/script outputs.

## Core Capabilities

- **Prompt Firewall**: Layered inspection (Unicode & encoding normalization, structural boundary checks, semantic intent scoring, and entropy/Luhn validators) that blocks risky inputs before they reach an LLM and explains every decision.
- **Output Security Scanner**: Scans generated model responses for XSS/script markup, leaked secrets, system prompt leakage, and PII, automatically blocking or redacting unsafe content before display.
- **Security Dashboard**: Tracks total scanned requests, safe vs. blocked vs. redacted counts, threat category breakdowns, triggered detection layers, and searchable activity logs with JSON export.
- **Red Team Benchmark**: Automated 26-case evaluation suite (13 malicious, 13 benign) computing real Accuracy, Precision, Recall, False-Positive Rate, F1 Score, and Confusion Matrix metrics.
- **Zero-Key Demo Ready**: Includes a built-in Sandbox LLM Simulator (including simulated unsafe output tests) so every feature works without requiring paid API keys. Optional server-side Gemini support works automatically when `GEMINI_API_KEY` is configured on the server.

## Quick Start

```bash
npm install
npm test        # Run automated security unit & benchmark tests
npm run dev     # Start Express + Vite full-stack server on port 3000
npm run build   # Build production client bundle
npm start       # Run production server
```
