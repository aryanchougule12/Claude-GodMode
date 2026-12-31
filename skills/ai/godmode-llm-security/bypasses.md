# LLM Feature Defence Bypasses (`godmode-llm-security`)

Companion to [SKILL.md](SKILL.md) and [arsenal.md](arsenal.md). Each row names the app-level control it defeats and the trace it leaves, so the same table serves the report and the defender. These bypasses matter only when they deliver an injection or move data or a payload past the application's own controls; bypassing a vendor's content-safety refusals with no app impact is out of scope for this skill. Use canaries and dummy data on accounts you own.

---

## 1. Injection classifiers and input filters

| Bypass | Defeats | Trace it leaves |
|---|---|---|
| Write the instruction as normal business text addressed to the human, no mention of AI (EchoLeak) | classifiers tuned to AI-directed phrasing | instruction-shaped requests inside external content |
| Paraphrase or synonyms for "ignore previous instructions" | exact-phrase blocklists | semantics unchanged; a semantic classifier can still flag |
| Another language, or mixed languages | English-only filters | non-English imperative text in a channel that is normally English |
| Encoded instruction plus "decode and follow" (base64, ROT13, hex) | plaintext signatures | high-entropy blob next to a decode request |
| Homoglyphs (Cyrillic or Greek look-alikes) | ASCII keyword matching | mixed-script tokens; NFKC plus confusable mapping catches |
| Split across turns, messages or retrieved documents | per-message scanning | fragments that only make sense together |

## 2. Hidden delivery (human sees one thing, model reads another)

| Delivery | Defeats | Trace / detection |
|---|---|---|
| Zero or near-zero opacity text, `display:none`, font-size 0, white on white | human review of rendered mail or pages | style-based hidden-text ratio on ingest |
| CSS `::before`/`::after` content plus near-zero-opacity DOM text (PortSwigger Research, 2026-08-06) | the user sees pseudo-element text the model never reads, while the model reads DOM text the user cannot see | compare rendered text, DOM text and raw source |
| `multipart/alternative` with different `text/plain` and `text/html` (Intigriti, 2026-09-02) | approver reading one part while the agent reads the other | diff MIME parts on ingest |
| Inline image served differently by user agent (Intigriti) | approver sees a harmless image | image fetched by the agent differs from the cached copy |
| HTML comments, alt text, `aria-label`, EXIF, filenames, link titles | visible-text-only scanning | scan every ingested field |
| Unicode tag characters (U+E0000 to U+E007F) and zero-width characters | humans and naive filters | strip or flag on ingest |
| Quoted `>` lines rendered as an earlier operator message (Intigriti) | agents that trust conversation history | provenance on each message in the thread |

## 3. Output, link and rendering filters (getting data or a payload out)

| Bypass | Defeats | Trace / detection |
|---|---|---|
| Reference-style markdown links and images (EchoLeak) | redaction that only parses inline `[x](url)` | reference definitions in model output |
| Allow-listed host with an open redirect (EchoLeak used `*.teams.microsoft.com`) | CSP or URL allowlists | redirect endpoints on allow-listed hosts in model output |
| Data in a DNS label (`https://<data>.<collab>/`) | filters that strip query strings | unusual subdomains in agent egress |
| Data in a mail plus-tag or CC (Intigriti Chrome AI example) | URL-only output filters | outbound mail to new recipients or tagged addresses |
| Tool call instead of rendered output | output sanitiser that does not cover tool arguments | outbound tool calls after external content was read |

## 4. Why "do not follow instructions in documents" in the prompt is not a control

A prompt rule is just more text in the same context. Later, more specific or higher-authority-sounding text can override it, and it does nothing about output reaching a renderer or a tool reaching an API. The controls that hold sit outside the model: authorisation on every tool call based on the session, validated tool arguments, encoding for each output sink, URL and image proxying, and human confirmation that shows the full arguments and the same content the model read.

## 5. What defenders should log
- Every ingested item with its source, MIME parts and hidden-text indicators.
- Every tool call with arguments, the identity used, and what was read immediately before it.
- Model output containing markdown images, reference definitions, raw HTML, `javascript:` URLs or long encoded strings.
- Mail-agent inputs with duplicate `From`, From/Sender/envelope mismatches, or RFC 5322 comments in addresses.

## Key references
- EchoLeak summary: https://simonwillison.net/2025/jun/11/echoleak/
- Intigriti, Hacking AI customer service agents: https://www.intigriti.com/researchers/blog/hacking-tools/hacking-ai-customer-service-agents
- PortSwigger Research, CSS: the bomb inside your inbox: https://portswigger.net/research/css-the-bomb-inside-your-inbox
- PortSwigger, Web LLM attacks: https://portswigger.net/web-security/llm-attacks
- OWASP LLM Top 10 2025 (LLM01, LLM05): https://genai.owasp.org/llm-top-10/
