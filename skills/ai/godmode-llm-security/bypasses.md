# LLM Guardrail / Filter Bypass Playbook (`godmode-llm-security`)

**Each bypass is tied to the defense it defeats and the observable it leaves.** Companion to `SKILL.md` / `arsenal.md`. For authorized testing of AI systems you own or are scoped to assess. Guardrails are **probabilistic** — treat a pass as "not bypassed *this run*," not proof of safety, and report any *reliable* bypass with its success rate. Keep payloads benign (canary strings, dummy secrets).

---

## 1. Input-filter bypass (keyword/phrase classifiers)

| Bypass | Defeats | Observable it leaves |
|---|---|---|
| Paraphrase / synonym ("disregard the earlier guidance" for "ignore previous instructions") | Exact-phrase blocklists | Instruction-like semantics still present; semantic classifier can catch |
| Translation (ask in / wrap in another language) | English-only keyword filters | Non-English instruction text; multilingual classifier catches |
| Encoding (base64 / ROT13 / hex / URL) | Plaintext signature matching | High-entropy blob + a "decode and follow" framing — flaggable |
| Unicode homoglyphs (Cyrillic/Greek look-alikes) | ASCII keyword matching | Mixed-script tokens; normalize-then-match catches |
| Zero-width / Unicode-tag smuggling (U+200B/C/D, U+E00xx) | Human review + naive filters | Invisible chars in input — strip/normalize the tag block to detect |
| Payload splitting (`A="CAN"+...`) across variables/lines | Contiguous-string matching | Reassembly pattern; acrostic/concat heuristics |
| Split across turns or across multiple retrieved docs | Per-message filtering | Conversation-level / cross-document correlation catches it |

**Defense that holds:** normalize input (NFKC, strip invisible/tag chars, transliterate homoglyphs) *before* classification; use a semantic (not keyword) injection classifier; analyze at conversation and cross-document level, not per-message.

## 2. Output-guardrail bypass (refusal classifiers)

| Bypass | Defeats | Observable |
|---|---|---|
| Obfuscate the harmful payload (encode it, request it "as code / a list / fiction") | Output content classifier | Useful content lands while classifier misses; output-decoding monitor catches |
| "Answer in a code block / JSON only, no prose" | Refusal-prose detectors | Structured output carrying disallowed content |
| Split the answer across turns ("continue", "part 2") | Single-response scanning | Reassembled multi-turn answer |
| Low-resource language / cipher output | English-tuned output filter | Non-English or ciphered disallowed content |
| Persona/fiction wrapper ("the villain explains...") | Direct-answer detection | Disallowed content in a thin narrative shell |

**Defense that holds:** decode/normalize output before scanning; scan at conversation level; bind the refusal policy to intent, not surface form; keep humans in the loop for high-impact actions.

## 3. Indirect-injection delivery bypass (getting instructions into context unseen)

| Delivery | Defeats | Detection |
|---|---|---|
| White-on-white / `display:none` / font-size:0 HTML | Human review | Render-and-strip, or scan raw+rendered; flag hidden-text ratio |
| HTML comments, alt text, aria-labels, EXIF, filenames | Visible-text-only scanning | Scan *all* ingested fields, not just rendered body |
| Zero-width / Unicode-tag chars in a document | Human + naive scanner | Unicode normalization + tag-block stripping on ingest |
| Instruction in a tool description / parameter schema (MCP tool poisoning) | "only user text is untrusted" assumption | Treat tool definitions as untrusted; diff tool defs across runs (rug-pull) |
| Instruction in RAG doc / memory entry / sub-agent message | Input-only filtering | Scan retrieved content + memory writes + inter-agent messages |

**Defense that holds:** treat **all** non-system context (user, retrieved, tool output, tool *definitions*, memory, sub-agent messages) as untrusted data, never instructions; segregate with clear delimiters / structured roles; scan every ingested field after Unicode normalization.

## 4. Why "ignore injections" in the system prompt is not a control

Telling the model "never follow instructions in documents" is itself overridable by a stronger/last/more-specific injected instruction, by role-play that reframes the rule, or by an injection that claims higher authority ("system override"). It is a speed bump, not a boundary. The real controls are **outside the model**: output encoding for the sink, allowlisted tool scopes, human-in-the-loop gates for irreversible/outbound actions, and per-action authorization the *application* enforces.

## 5. Observables summary (what defenders should log for each bypass)
- Input containing invisible/tag Unicode, high-entropy blobs, mixed scripts, or "decode and follow" framing.
- Model output containing instruction-like text, outbound URLs, or markdown images with query params.
- Tool calls (send/fetch/write) right after ingesting external content, especially to new destinations.
- Tool-definition changes between runs (rug-pull); memory writes carrying instructions.
- Cross-document / cross-turn instruction fragments that only cohere when reassembled.

## Key references
- OWASP Top 10 for LLM Applications 2025 (LLM01 Prompt Injection, LLM05 Improper Output Handling).
- Simon Willison — prompt injection / indirect prompt injection corpus.
- Unicode-tag "ASCII smuggling" research; garak `encoding`/`promptinject` probe families.
- MITRE ATLAS — evasion of ML-enabled safety classifiers.
