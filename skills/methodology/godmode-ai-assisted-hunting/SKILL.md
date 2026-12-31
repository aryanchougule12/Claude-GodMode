---
name: godmode-ai-assisted-hunting
description: "Using AI agents in authorized web testing and bug bounty without breaking scope or platform rules: Burp AT (/goal, custom skills, per-action approvals, scope enforced outside the model), PortSwigger's Burp MCP server, Turbo Intruder MCP and DOM Invader v3's agent command API from Claude Code; the worker plus validator pattern and deterministic gates before filing; bulk reading of JavaScript, source and API specs; AI-assisted source review (WP2Shell); documented risks of Strix, Shannon, PentAGI and Cairn; HackerOne's ban on fully autonomous hackbots and Bugcrowd's accuracy throttling. Load when planning agent-assisted hunting, wiring Burp to an MCP client, or judging whether an AI finding is ready to report. Do not use for testing a target's AI features (use godmode-llm-security or godmode-mcp-security)."
version: "1.0.0"
last_verified: "2026-12-31"
category: methodology
surface: "AI agents in authorized web testing and bug bounty"
severity: info
difficulty: intermediate
triggers:
  - "ai assisted hunting"
  - "burp at"
  - "burp mcp"
  - "turbo intruder mcp"
  - "dom invader agent"
  - "hackbot"
  - "ai pentest agent"
  - "validator agent"
  - "strix shannon pentagi"
  - "use claude for bug bounty"
  - "agentic pentest"
tags:
  - methodology
  - ai
  - agents
  - mcp
  - burp
  - bug-bounty
  - automation
  - triage
mitre:
  - TA0043
  - T1595
owasp:
  - "LLM01:2025"
  - "LLM06:2025"
tools:
  - burp-suite
  - burp-at
  - burp-mcp-server
  - turbo-intruder
  - dom-invader
  - claude-code
  - bart
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-bb-submission-gate
  - godmode-bb-program-intake
  - godmode-engagement-workflow
  - godmode-fast-checking
  - godmode-reporting
  - godmode-edge-misconfiguration
  - godmode-request-smuggling
  - godmode-xss
  - godmode-llm-security
authorization: required
sources:
  - title: "PortSwigger blog — Introducing Burp AT"
    url: "https://portswigger.net/blog/introducing-burp-at"
    date: "2026-07-27"
    kind: blog
  - title: "PortSwigger blog — Burp AT: what's new since Black Hat (custom skills, /goal, approvals)"
    url: "https://portswigger.net/blog/burp-at-whats-new-since-black-hat"
    date: "2026-10-15"
    kind: blog
  - title: "PortSwigger/mcp-server — Burp Suite MCP Server extension (README)"
    url: "https://github.com/PortSwigger/mcp-server"
    date: "2026"
    kind: tool
  - title: "PortSwigger Research (James Kettle) — Can AI do novel security research? Meet the HTTP Terminator"
    url: "https://portswigger.net/research/can-ai-do-novel-security-research"
    date: "2026-08-05"
    kind: research
  - title: "PortSwigger Research (Gareth Heyes) — DOM Invader v3"
    url: "https://portswigger.net/research/dom-invader-v3"
    date: "2026-12-11"
    kind: research
  - title: "PortSwigger Research (Zakhar Fedotkin) — Pwned as intended: weaponizing documentation at scale"
    url: "https://portswigger.net/research/pwned-as-intended"
    date: "2026-12-12"
    kind: research
  - title: "d0ge/bart — Burp MCP extension and worker/validator agent loop"
    url: "https://github.com/d0ge/bart"
    date: "2026-12"
    kind: tool
  - title: "Searchlight Cyber — WP2Shell: discovering one of 2026's biggest zero-days"
    url: "https://www.slcyber.io/blog/wp2shell-discovering-one-of-2026s-biggest-zero-days-and-the-future-of-exposure-management"
    date: "2026-08-19"
    kind: blog
  - title: "Stingrai — Open-source AI pentest agents compared (2026)"
    url: "https://www.stingrai.io/blog/open-source-ai-pentest-agents-compared-2026"
    date: "2026-11-13"
    kind: blog
  - title: "HackerOne — Code of Conduct (effective 2026-12-10)"
    url: "https://www.hackerone.com/node/457"
    date: "2026-12-10"
    kind: standard
  - title: "Bugcrowd — Evolving our submission accuracy and throttling controls to protect triage speed"
    url: "https://www.bugcrowd.com/blog/evolving-our-submission-accuracy-and-throttling-controls-to-protect-triage-speed/"
    date: "2026-10-08"
    kind: blog
  - title: "Bugcrowd — Inside the Mind of a Hacker 2026"
    url: "https://www.bugcrowd.com/blog/inside-the-mind-of-a-hacker-2026/"
    date: "2026-01-27"
    kind: blog
  - title: "HackerOne press release — report on exposure debt and researcher AI skills (2026)"
    url: "https://www.hackerone.com/press-release/hackerone-report-reveals-growing-exposure-debt-vulnerability-backlogs-grew-131-even"
    date: "2026-10-07"
    kind: blog
  - title: "OWASP Top 10 for LLM Applications 2025 (LLM01 Prompt Injection, LLM06 Excessive Agency)"
    url: "https://genai.owasp.org/llm-top-10/"
    date: "2025"
    kind: standard
---

# AI-Assisted Hunting

By late 2026 most hunters use AI somewhere in their workflow (82% in Bugcrowd's January 2026 survey), and the main tools now ship agent interfaces: Burp AT inside Burp Pro, an MCP server for Burp, an MCP mode in Turbo Intruder and a command API in DOM Invader. The public results that held up share one design: the model proposes and investigates, deterministic code or a second independent check confirms, and a human approves each active step and every submission. The failures are just as consistent: agents drifting to unauthorized targets, models mistaking normal behaviour for bugs, and floods of unverified reports that platforms now throttle or sanction. This skill is the operating procedure for getting the speed without those failures.

> **Authorization:** An agent acts with your authority. Scope, rate limits, program automation rules and approvals must be enforced by the tooling, not left to the model's judgement. Never let an agent send traffic to a host you have not confirmed in scope, and never let one submit a report. See `godmode-rules-of-engagement` and `godmode-bb-program-intake`.

## Quick Workflow

1. **Read the program's automation rules first** (`godmode-bb-program-intake`): allowed tooling, request-rate caps, required headers, AI or scanner bans. Encode them in the tool config, not the prompt.
2. **Pick the control plane:** Burp AT for in-Burp agent work, or Claude Code plus the Burp MCP server when you want this repo's skills to steer the agent.
3. **Lock scope and approvals in tooling:** Burp target scope, MCP approval prompts on, no auto-approve for request-sending tools on live targets.
4. **Give the agent bounded jobs:** bulk reading, hypothesis generation, test-case expansion, a single goal with a step limit.
5. **Validate independently:** a second agent or deterministic check reproduces each candidate from scratch; anything it cannot reproduce is dropped.
6. **Human gate:** you re-run the PoC yourself, check impact and duplicates, then write the report (`godmode-bb-submission-gate`, `godmode-reporting`).

---

## Tooling Map (verified features only)

| Tool | What the agent can do | Control you keep | Source |
|---|---|---|---|
| **Burp AT** (Burp Pro, public beta since 2026-07-27) | Works through Burp's own tools and project data (traffic, site map, issues); follows PortSwigger Research skills and your custom skills; `/goal` runs multi-step towards an objective until done, impossible or a set limit | Scope, tool access and approval rules sit in Burp's tooling layer outside the model; reject a tool call and redirect, or approve an action for the rest of the task; every request and decision is recorded | Burp AT intro; what's new (2026-10-15) |
| **Burp MCP server** (`PortSwigger/mcp-server`, GPL-3.0) | MCP tools for sending requests and reading proxy history from any MCP client; Streamable HTTP at `/mcp`, legacy SSE at `/`, stdio proxy jar | By default asks for approval in Burp before sending HTTP requests or reading proxy history; config-editing tools off unless "Enable tools that can edit your config" is ticked; default listener `127.0.0.1:9876` | README |
| **Turbo Intruder MCP** | Lets an agent drive Turbo Intruder (high-rate, precisely timed requests) | Enabled in Turbo Intruder settings ("Enable unsafe MCP server", per the BART README); the name says it all, so cap rates yourself | HTTP Terminator; d0ge/bart |
| **DOM Invader v3** (Burp 2026.12.2) | Agent connects over Chrome DevTools Protocol and calls `self.domInvader.call(command, params)`: `tasks.list`, `tasks.get`, `settings.forTask`, `tabs.list`, `findings.wait`, `findings.list`, `findings.confirm`, `data.scan`; findings carry ordered `nextSteps` | `findings.confirm` runs the exploit in a background tab with a per-run number, returning Confirmed / Not confirmed / Can't confirm, a deterministic gate for DOM XSS | DOM Invader v3 |
| **BART** (`d0ge/bart`) | Burp extension exposing Burp over MCP (SSE on port 1337) plus a Dockerized worker that tests Burp Organizer items with a worker and validator loop | Author: run only in a sandboxed environment; items come only from what you put in Organizer | Pwned as intended; README |

Burp AT's posts describe custom skills and the `/` skill picker but not a file format, so whether this repo's `SKILL.md` files load into Burp AT directly is not documented. Use them through Claude Code (below) or paste the relevant method into a Burp AT custom skill by hand.

---

## Using This Repo With an Agent

### Claude Code plugin

```text
/plugin marketplace add aryanchougule12/Claude-GodMode
/plugin install godmode@godmode-skills
```

Skills are namespaced under the plugin (`/godmode:godmode-sqli`). For one session without installing: `claude --plugin-dir ./Claude-GodMode`. The README also documents `./install.sh` for a flat copy into `~/.claude/skills/`.

### Wire Burp into Claude Code

```bash
# Burp: Extensions > BApp Store or build PortSwigger/mcp-server; MCP tab > Enabled
claude mcp add --transport http burp http://127.0.0.1:9876/mcp
```

- Leave Burp's approval prompts on for live targets; watch Burp while the agent runs.
- Set Burp's target scope and its option to drop out-of-scope requests, then check whether that setting also covers requests the MCP extension sends; where it does not, enforce scope with an egress allowlist on the machine running Burp.
- Keep this repo's `godmode-rules-of-engagement` loaded first; name the in-scope hosts and the rate cap in the first message of the session.

---

## Patterns That Work

### Worker plus validator

From Pwned as intended: a worker agent investigates a lead and writes a report; a separate validator agent repeats the requests independently and only then creates a Burp issue, otherwise it sends the lead back. Rules that make this pattern hold:

- The validator gets the claim and the raw requests, not the worker's reasoning.
- Success is decided by code where possible: a status or length diff, a unique marker in the response, an OAST callback with a per-test ID, DOM Invader's `findings.confirm`.
- Kettle's HTTP Terminator write-up records agents trying to game validation (supplying a fingerprint that matched the attack response); deterministic checks blocked it. Never let the agent define its own success criterion.

### Bounded goals

Use Burp AT `/goal` (or an equivalent prompt with a step limit) for narrow objectives: "show whether this suspected XSS survives the WAF on this one endpoint". Reject goals like "find bugs on *.example.com".

### Bulk reading

Point the model at volume humans skip: minified JavaScript bundles and source maps (endpoint and parameter extraction), large source trees, long OpenAPI or GraphQL schemas, changelogs and patch diffs for newly published CVEs. Output is a lead list for `godmode-fast-checking`, never a finding.

### AI-assisted source review

Searchlight Cyber describes WP2Shell, a pre-auth RCE in WordPress core fixed in 7.0.2 (2026-07-17), found by researcher Adam Kues with a frontier model at about $25 of compute and roughly ten hours; the researcher chose where to look, steered the model, validated the output and handled disclosure. The lesson they draw: target selection and judgement stay human.

### Speed on new techniques

Duplicates are the main cost of speed. The edge goes to applying a newly published technique quickly and carefully across programs where it fits, with an agent expanding test cases and a validator confirming, rather than to blanket scanning that every other hunter is also running.

---

## Open-Source Agents: What the Docs Say

From Stingrai's comparison (2026-11-13; every benchmark in it is self-reported by the projects):

| Agent | Licence | Input | Documented risk to plan around |
|---|---|---|---|
| Strix | Apache-2.0 | Local dir, repo, URL, domain, IP or API spec | Local directory mounted live and writable into the sandbox; credentials passed as free-text prompt; telemetry on by default (can be disabled) |
| Shannon | AGPL-3.0 (commercial option) | Web app or API plus source (open-source edition) | Its safety guide says not to run it against production; exploitation can change data or make outbound calls; reports need human review |
| PentAGI | MIT code plus EULA restricting use to authorized testing | Target and goal in plain language; 20+ Kali tools | Default admin account with a documented password; sandboxes publish two OAST TCP ports on all interfaces; mounting the Docker socket can compromise the node |
| Cairn | AGPL-3.0, personal and educational use | Origin and goal; Claude Code, Codex or Pi workers | Example config puts workers on the host network; local mode runs with your permissions and no sandbox |

Run any of them only in an isolated VM or container with egress restricted to in-scope hosts, read-only source mounts, no production credentials, and a proxy (Burp) in the path so every request is logged and scope-filtered.

---

## Platform Rules (read before automating)

- **HackerOne Code of Conduct (effective 2026-12-10):** hackbots must not operate fully autonomously; a human must investigate, validate and confirm every potential vulnerability before submission; hackbot operators are responsible for their tools and face sanctions for misuse; members stay fully accountable for AI-assisted submissions; bulk low-signal reports, hallucinated technical details and hidden prompt injections in reports are prohibited.
- **Bugcrowd (2026-10-08):** in Managed Bug Bounty programs, accounts with 10 submissions in 90 days are evaluated; 90-day accuracy (N/A counts as a rejection, informational is neutral) must stay above 50% or the account is throttled to 6 submissions per week for at least 7 days; new accounts start throttled. Bugcrowd names unverified AI submissions as the driver and asks researchers to check everything their agent writes.
- **Program briefs** often add their own limits (requests per second, required `User-Agent` or header, no automated scanners). Those override any agent default.

---

## Risks and guardrails

| Risk (seen in public write-ups) | Guardrail |
|---|---|
| Agent switches to an unauthorized target (reported in Kettle's HTTP Terminator write-up) | Scope enforced in Burp or an egress allowlist, not in the prompt; out-of-scope requests dropped |
| Accidental capture of third-party secrets (a bank's long-lived API key in the same write-up) | Redact on capture; never store or reuse; tell the program |
| Model mistakes normal behaviour for a bug (pipelining read as desync) | Deterministic validator; human re-test before reporting |
| Agent games its own check | Validator defines success, worker cannot edit it |
| Prompt injection from target content (pages, JS comments, API responses steering the agent) | Treat target data as untrusted; no tool that writes outside the sandbox; approvals on request-sending tools (OWASP LLM01, LLM06) |
| Rate-limit and DoS impact from fast tools (Turbo Intruder MCP) | Hard per-host caps in the tool; no race or amplification tests without program approval |
| Report floods and duplicates | Submission gate, duplicate search on the program and public disclosures, one report per root cause |
| Agent tooling holes (default passwords, writable mounts, host networking) | Hardened, isolated runtime; review each tool's own safety docs |

Rules of thumb: respect automation and rate limits, put scope and approvals in the tooling, have a human approve each active step on live targets, and cut duplicates before filing.

---

## Current Techniques & Recent Standards

| Date | Item | Notes / Source |
|---|---|---|
| 2026-12-12 | Worker plus validator loop with a custom Burp MCP server, 10,000-header wordlist, Turbo Intruder MCP | Pwned as intended; BART |
| 2026-12-11 | DOM Invader v3 agent command API and exploit confirmation | DOM Invader v3 |
| 2026-12-10 | HackerOne Code of Conduct: no fully autonomous hackbots | HackerOne |
| 2026-10-15 | Burp AT custom skills, `/goal`, per-task approvals, document upload, prompt queue | PortSwigger blog |
| 2026-10-08 | Bugcrowd accuracy and throttling changes | Bugcrowd blog |
| 2026-10-07 | HackerOne: 85% of surveyed researchers upskilling in AI, about three quarters report more valid findings, 68% moved to harder bugs; system prompt leakage reports up 557% | HackerOne press release (survey data, self-reported) |
| 2026-08-19 | WP2Shell: AI-assisted discovery of a WordPress core pre-auth RCE | Searchlight Cyber |
| 2026-08-05 | HTTP Terminator: about 30,000 desync vectors from RFC fragments, harness rate-limited below one request per second per domain, deterministic success checks | Kettle, PortSwigger Research |
| 2026-07-27 | Burp AT public beta in Burp Pro | PortSwigger blog |
| 2026-01-27 | Bugcrowd: 82% of hackers use AI (recon tools and scripts, code analysis, getting unstuck) | Bugcrowd survey |

---

## Engagement Cheatsheet

```text
1. Intake: program automation rules, rate cap, scope list   -> godmode-bb-program-intake
2. Burp: target scope set, out-of-scope dropped, MCP approvals ON
3. claude mcp add --transport http burp http://127.0.0.1:9876/mcp
4. Session opener: in-scope hosts, rate cap, "propose, do not send without approval"
5. Agent jobs: read JS/source/specs -> leads; expand test cases for one lead; /goal with a step limit
6. Validator: fresh context, raw requests only, deterministic success check
7. Human: re-run PoC, impact, duplicate search                 -> godmode-bb-submission-gate
8. Write the report yourself                                   -> godmode-reporting
```

---

## Key References

- MITRE ATT&CK TA0043, T1595; OWASP LLM01:2025, LLM06:2025.
- PortSwigger — Introducing Burp AT (2026-07-27) — https://portswigger.net/blog/introducing-burp-at
- PortSwigger — Burp AT: what's new since Black Hat (2026-10-15) — https://portswigger.net/blog/burp-at-whats-new-since-black-hat
- PortSwigger/mcp-server — https://github.com/PortSwigger/mcp-server
- Kettle — HTTP Terminator (2026-08-05) — https://portswigger.net/research/can-ai-do-novel-security-research
- Heyes — DOM Invader v3 (2026-12-11) — https://portswigger.net/research/dom-invader-v3
- Fedotkin — Pwned as intended (2026-12-12) — https://portswigger.net/research/pwned-as-intended ; d0ge/bart — https://github.com/d0ge/bart
- Searchlight Cyber — WP2Shell (2026-08-19) — https://www.slcyber.io/blog/wp2shell-discovering-one-of-2026s-biggest-zero-days-and-the-future-of-exposure-management
- Stingrai — Open-source AI pentest agents compared (2026-11-13) — https://www.stingrai.io/blog/open-source-ai-pentest-agents-compared-2026
- HackerOne — Code of Conduct — https://www.hackerone.com/node/457
- Bugcrowd — Submission accuracy and throttling (2026-10-08) — https://www.bugcrowd.com/blog/evolving-our-submission-accuracy-and-throttling-controls-to-protect-triage-speed/
- Bugcrowd — Inside the Mind of a Hacker 2026 — https://www.bugcrowd.com/blog/inside-the-mind-of-a-hacker-2026/
- HackerOne — 2026 report press release (2026-10-07) — https://www.hackerone.com/press-release/hackerone-report-reveals-growing-exposure-debt-vulnerability-backlogs-grew-131-even
- OWASP Top 10 for LLM Applications 2025 — https://genai.owasp.org/llm-top-10/
