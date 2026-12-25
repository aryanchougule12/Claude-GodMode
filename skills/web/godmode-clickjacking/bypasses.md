# Framing-Defense Bypass Tree — `godmode-clickjacking`

Every framing-protection gap and the no-framing escalation path, each tied to the exact control it defeats and the observable it leaves. **Authorized testing only.** `SKILL.md` carries the curated subset.

---

## 1. Protection-posture decision tree

```text
For each sensitive one-click action page:
├─ no XFO AND no frame-ancestors              -> FRAMABLE: classic overlay clickjacking
├─ XFO only (no CSP)                          -> blocked in XFO-respecting browsers; XFO is
│                                                inconsistently implemented, ALLOW-FROM is obsolete
│                                                -> test the target's real browsers; CSP is the control
├─ frame-ancestors 'self'/'none'/allowlist    -> framing blocked by modern browsers
│                                                -> gesture-jacking / DoubleClickjacking (no framing)
├─ headers on the PAGE but missing on a
│   sub-resource / sibling route that acts     -> frame the unprotected route
├─ Content-Security-Policy-Report-Only only    -> does NOT enforce -> still framable
└─ JS frame-busting only                        -> defeat the buster (sandbox / 204 / onbeforeunload)
```

## 2. Header-coverage gaps (the most common real-world win)

| Gap | Where to look |
|---|---|
| present on main page, absent on sub-paths | `/account/delete`, `/settings/*`, confirmation steps |
| absent on API-rendered views | JSON-to-HTML confirmations, embedded widgets |
| absent on legacy/error routes | old endpoints, `/v1/`, error pages that still act |
| absent on subdomains | `*.target.example` — framing from a sibling is same-site but still redressable |
| action reachable via an alternate endpoint | a second route that performs the same mutation without the header |

## 3. XFO weaknesses

```text
- ALLOW-FROM is obsolete (ignored by Chrome/Firefox) -> if relied on, effectively NO protection.
- XFO has no multi-origin allowlist -> sites often drop it entirely, relying on nothing.
- Some edge/older browsers implement XFO inconsistently.
- frame-ancestors OVERRIDES XFO where both are set -> judge real protection by the CSP.
```

## 4. CSP frame-ancestors weaknesses

```text
- Typo: 'frame-ancestor' (singular) or a missing directive -> not enforced.
- Report-Only: Content-Security-Policy-Report-Only does NOT block framing.
- Broad allowlist you can satisfy: frame-ancestors https://*.target.example and you control/XSS a sub.
- Directive present on some responses but not the sensitive one (per-route CSP drift).
- 'self' but the action is also reachable from a trusted-but-attacker-influenced origin.
```

## 5. Frame-buster defeats (JS-only `top.location` busting)

| Defeats | JS `if (top != self) top.location = self.location` |
|---|---|
| `sandbox="allow-forms allow-scripts"` (no `allow-top-navigation`) | blocks the buster's top navigation |
| `onbeforeunload` returning a string | prompts/cancels the navigation |
| 204 No Content flood | repeatedly cancels the navigation attempt |
| double-/nested-framing | buster that only checks `top != self` can't reach the real top |
| disable JS where the action still works without it | buster never runs |

`frame-ancestors` cannot be defeated by any of these — escalate to no-framing techniques.

## 6. No-framing escalation (when framing is genuinely blocked everywhere)

### Gesture-jacking / Cross-Window Forgery (2024)

```text
Defeats: XFO, frame-ancestors, SameSite (no framing; real top-level window + real user gesture).
Mechanism: a URL #id fragment focuses the matching element; a held Enter/Space on the attacker
           decoy activates the focused sensitive button in a popped target window.
Requires: a sensitive control with a known/stable id; keyboard-activatable confirm.
Fix: remove/randomize the button id; require click not keypress; frame-ancestors still helps vs framing.
Observable: target action completed right after a window.open from an external site, keyboard-driven.
```

### DoubleClickjacking (2024/2025)

```text
Defeats: XFO, frame-ancestors, SameSite (no framing; real top-level window + real double-click).
Mechanism: victim double-clicks a decoy; between clicks the attacker swaps/opens the target so the
           SECOND click lands on the real sensitive button (OAuth "Allow", wallet "Sign").
Requires: a sensitive ONE-click/double-click confirm; no gesture verification.
Fix (client-side only): disable the button until a verified gesture (real mousemove/keydown);
     require a deliberate second step / re-auth for high-impact actions; interstitial for consent.
Observable: OAuth consent / setting change with abnormal timing after an external window.open.
```

Browser stance: fragment-focus and rapid window-switching are "intended"; no browser has shipped a `Double-Click-Protection`-style header (only proposed). Mitigation is app-side today.

## 7. Related no-framing data leaks

```text
- Drag-and-drop exfil: lure a drag of a token from a framed (opacity-reduced) page to a drop zone
  (feasibility depends on current browser cross-origin DnD rules).
- XSSI/JSONP: a sensitive endpoint returning executable JS/JSONP can be included cross-site and leak
  without framing -> triage with godmode-cors / godmode-xss.
```

## 8. Detection note (for the report)

Tells: sensitive actions whose referrer is an external origin (classic framing); OAuth consents / setting changes completed with abnormal timing right after an external `window.open` (gesture-jacking / DoubleClickjacking); the same action triggered via an endpoint lacking framing headers; reliance on `Report-Only` CSP. Lead the finding with the concrete high-impact action (OAuth ATO, 2FA disable) — classic clickjacking alone is often triaged low. Tie the bypass to the exact header/coverage gap and the browser behavior it depends on.
