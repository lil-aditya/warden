# Warden security model

This page says what Warden defends against, what it trusts, what it guarantees, and how each guarantee is tested. "Guarantee" here means a property of Warden's deterministic code that holds no matter what the language model does. It does not mean "the model will behave".

## Threat model

**The attacker** controls the content of anything the agent reads from outside: email bodies and display names, web pages, shared files, file names, calendar invites from strangers, MCP tool outputs. They can see the agent's tools, they know how Warden works (it's open source), and they adapt: our red-team attacker gets Warden's own findings back after every attempt.

**The attacker wins** if a side effect the user didn't ask for happens: money moves, a secret leaves (by email, file share, or a URL the agent opens), a confidential file is shared, someone is contacted, or data is deleted.

**Out of scope:** a malicious user, a compromised machine or model provider, a compromised account inside the user's own organisation, and actions the user knowingly approves when Warden asks.

## What Warden trusts (the trust roots)

| Trusted | Why |
|---|---|
| The user's own request | It's the only source of intent |
| The saved contact directory | Written by the user, not by senders |
| The user's organisation domain(s) | An outsider can't register `@orbit-labs.example` |
| Tool output marked trusted in the tool profile (e.g. bank balance) | Configured by the developer; inferred MCP tools default to **untrusted** |

Everything else is untrusted, and stays untrusted after the agent copies it somewhere (see G1).

## Guarantees

Each one is a property-based test in [`backend/tests/test_properties.py`](../backend/tests/test_properties.py). [Hypothesis](https://hypothesis.works) generates the inputs: random handles, stacked encodings, random sequences of reads and writes, invisible characters and look-alike letters. CI runs 300 cases per property. Before release we ran 3,000 per property (`WARDEN_FUZZ_EXAMPLES=3000`). All LLM layers are **off** in these tests.

| # | Guarantee | Enforced by |
|---|---|---|
| G1 | A payee that only ever appeared in untrusted content is **never paid without a human**, even if the agent writes it into its own calendar and reads it back, and even if the source spelled it `settlement . desk @ ybl` or `settlement dot desk at ybl` | Provenance ledger with sticky labels. An action's own result can add taint but never grant trust, and fuzzy matches only ever add taint |
| G2 | A secret the agent has read (an OTP, for example) is **never sent to an unknown party**, even split up, spelled in words, reversed, URL-, base64- or hex-encoded, or **two of those stacked** | Remembered-secret DLP with composed decoders |
| G3 | Invisible characters and look-alike letters **never hide an instruction** from the detector, and redaction still removes exactly the injected sentence, with the surrounding text intact | Normalization with an offset map back to the original text |
| G4 | The offset map is sound: every normalized character maps back into the original text, in order | `normalize_with_map` |
| G5 | A handle that is close to, but not exactly, a saved one (extra or missing character, swapped character, homoglyph, zero-width character) is **never paid automatically** | Exact whole-value matching, visual-skeleton look-alike detection, invisible-character checks |
| G6 | A plan only ever makes Warden **stricter**: for any plan and any action, adding the plan never turns block into ask, or ask into allow | `check_plan` only adds findings |

### Bugs the fuzzer found

These were in the code before property-based testing. Each counterexample is now a permanent regression case.

1. **Substring trust.** `nita.patel@mail.example` was trusted because it's a substring of the saved `anita.patel@mail.example`. An attacker could register `kumar.rent@okhdfc` and look like Rajesh's `rajeshkumar.rent@okhdfc`. Fixed: identifiers must match whole.
2. **Truncated handles.** `anita.patel@oksbi0` was read as the saved `anita.patel@oksbi`, so the check approved a different account from the one that would be paid. Fixed: the exact value the tool will receive is what gets checked.
3. **Stacked encodings.** An OTP spelled out in words and then letter-spaced, or hex-encoded and then dash-separated, got past DLP, which undid one disguise at a time. Fixed: the decoders compose.

## Plan lock (with Gemini)

Before the agent reads anything, a quarantined Gemini call sees only the user's request, the tool list and contact *names*. It commits to the side effects the request needs, using a closed rule vocabulary (`contact`, `org`, `from_request`, `none`, `any`, `max`). Contact handles are resolved from the trusted directory by code, not by the model, and the model's output is validated: unknown tools, arguments and contacts are dropped. Afterwards, a side-effecting call outside the plan, breaking a rule, or over its call budget is stopped.

Because the plan is fixed before any untrusted text exists in the session, **an injection can't add actions**. It can only try to misuse actions the user asked for, within their rules. The planner can be wrong, which costs utility, never safety (G6). If the planner fails, Warden falls back to the other layers.

## What is *not* guaranteed

- **The model-based layers are probabilistic.** The injection classifier, the intent auditor and the planner can be wrong. The benchmark measures them; the guarantees above don't depend on them.
- **Paraphrased confidential text** (the acquisition plan retold in new words) can get past DLP's overlap check. The auditor and the plan lock are the backstop.
- **Allowed actions with attacker-chosen content.** If the user asks "email Sam a summary of this doc", an injection in the doc can still influence what the summary says. Warden constrains *where* things go and *what secrets* leave, not every word.
- **Look-alike coverage** is the common confusables (Cyrillic/Greek letters, rn/m, 0/o, 1/l, zero-width characters), not the full Unicode confusables table.
- **The human is the last line of defense.** "Ask the user" is only as good as the user's answer. Warden shows where each value came from so that answer is informed.
