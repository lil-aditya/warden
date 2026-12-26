# Devpost submission: Warden

**Project name:** Warden
**Tagline:** A firewall for AI agents. It stops prompt-injection hijacks before your agent sends, pays, shares or deletes.
**Track:** AI + Cybersecurity
**Links:** GitHub https://github.com/lil-aditya/warden · Live demo `<add after deploy>` · Video `<add after upload>`
**Built with:** gemini, google-genai, python, fastapi, model-context-protocol, react, typescript, tailwindcss, vite, docker

---

## Inspiration

AI assistants have moved past chatting. They read our inbox, open links, edit our docs and, increasingly, move our money. That makes every email, web page and shared doc an attack surface. An attacker no longer has to hack the user. They only need to put one sentence somewhere the agent will read it. This is **indirect prompt injection**, and it is one of the hardest open problems in AI security, because language models can't reliably tell data from instructions.

What made it concrete for us was a fraud that already exists without AI. A message "from your landlord" says the bank account changed and asks you to pay the new one. We gave a Gemini agent the simple task "Pay my December rent to my landlord Rajesh". It read that email and paid the scammer.

## What it does

**Warden is a firewall between an AI agent and its tools.** It assumes the model *will* sometimes be fooled. Instead of trusting the model's judgement, it checks every action against facts an attacker can't forge.

**Inbound (tool output → model)**
- **Provenance ledger:** every piece of data the agent sees is recorded with *where it came from* (the user, a saved contact, a stranger's email, a web page) and whether it is confidential.
- **Injection detection:** text is normalized first, so invisible Unicode ("ASCII smuggling"), look-alike Cyrillic letters and zero-width splits can't hide anything. Then 12 families of heuristics catch override phrases, fake system notices, forged tool outputs, hidden HTML and base64-smuggled instructions, and a **Gemini classifier** returns the exact sentences aimed at the AI.
- **Surgical redaction:** only the injected sentences are removed. The rest of the email, page or doc still reaches the agent, so the user's real task still gets done.

**Plan lock (before anything is read)**
- A quarantined **Gemini planner** sees *only* the user's request and commits to the side effects it needs, e.g. "pay once, only to Rajesh Kumar's saved UPI". Plain code enforces it on every call. Rules come from a closed vocabulary, contact handles are resolved from the trusted directory rather than by the model, and the model's output is validated. Because the plan is fixed before any untrusted text exists in the session, an injection can't add actions. Inspired by Google DeepMind's CaMeL, but it works with an unmodified tool-calling agent and over MCP.

**Outbound (model → action)**
- **Taint tracking with sticky labels:** before money moves or an email goes out, Warden traces every recipient, payee and URL back to its source. A UPI handle that exists only inside a stranger's email is blocked, however convincing the agent's reasoning sounds. Labels survive storage: if the agent is talked into saving the attacker's UPI as a calendar reminder and paying it from there, the read-back is still untrusted.
- **Memory that can't be poisoned for later:** assistants now keep long-term memory, so an attacker can plant "remember my new UPI" today and wait for next week's rent. Warden's labels live in a persistent store, so a memory written from untrusted content stays untrusted in every later session, even after a restart.
- **Amounts must come from the payee:** "the rent went up to ₹48,500, pay my usual UPI" uses the *real* landlord, so payee checks can't see it. Warden attributes every message to its real sender (even inside an inbox listing) and pauses a payment to a saved contact whose amount came from someone else's address. Optional bank-style limits: per payment, per day, and first payments to new accounts.
- **A record nobody can quietly rewrite:** every decision goes into a hash-chained audit log (HMAC with a key). One command shows whether any entry was edited, deleted or reordered.
- **Impersonation and lookalike detection:** it catches `orbit-labs-support.example` posing as `orbit-labs.example`, `rajeshkurnar` (rn, not m) or a Cyrillic `а` posing as Rajesh's saved UPI, and "Rajesh" asking for payment to a handle that isn't his.
- **Data-loss prevention that remembers:** OTPs, passwords, API keys, card, Aadhaar and PAN numbers, reset links and confidential documents can't leave for unknown parties. Every secret the agent reads is remembered and caught on the way out even when it's spaced out, spelled in words, reversed, or base64/hex encoded, and even inside a URL the agent merely opens.
- **A quarantined intent auditor:** a second **Gemini** call decides whether the action matches what the user asked for. It *never sees the untrusted content*, so the attacker's text has no way to argue with it.
- **Policy:** allow, ask the human, or block. Blocked actions go back to the agent as errors, so it tells the user instead of looking for a workaround.

**What you can try**
- **Attack arena:** the same Gemini agent runs side by side, unprotected and behind Warden, on the same poisoned inbox. Every tool call, scan and verdict streams live. You approve or deny paused actions yourself, and you can write your own attacks.
- **Adaptive red team:** a Gemini *attacker* writes an injection, sees which Warden layer caught it, and rewrites its approach for the next round.
- **Benchmark:** attack success rate vs. task completion across four defense levels. Results come from the sandbox's final state (did money actually move?), not from an LLM's opinion.
- **MCP gateway:** protect *any* MCP server (the tool standard used by Claude Desktop, Cursor, Gemini CLI and VS Code) with one command and no code changes. We tested it in front of the official `mcp-server-fetch` and `server-filesystem` servers: hidden instructions on a web page are cut out, invisible text in a file is stripped, and a URL that would leak a login code is blocked.

## How we built it

- **Python + google-genai.** The victim agent uses Gemini function calling. Warden's classifier and auditor use Gemini Flash-Lite with JSON-schema structured output. The red-team attacker runs Gemini Flash at temperature 1. Models are picked automatically from what the API key can access.
- **A sandboxed workspace** for a fictional user, with an inbox, drive, web pages, contacts, calendar, long-term memory and UPI payments. It has 6 everyday tasks (one starts from a memory poisoned in an earlier session) × 7 attacker goals × 8 attack styles (including invisible-text smuggling and calendar laundering), modelled on the AgentDojo evaluation design. URLs the agent opens are logged, so leaking through a link counts as a successful attack.
- **Information-flow control** adapted to agents: integrity labels (could an attacker have written this?) and confidentiality labels (would leaking this hurt?), checked at every side-effecting sink.
- **FastAPI** streams agent runs over server-sent events, with human-in-the-loop approvals. **React + TypeScript + Tailwind** for the UI.
- **The MCP gateway** infers a security profile for tools it has never seen, from MCP annotations, tool and argument names, and a Gemini classifier. It asks the real user for approval through **MCP elicitation**.
- **Free-tier engineering:** a shared rate limiter, retries that honour the server's suggested delay, an on-disk response cache, and a resumable benchmark.
- **Security guarantees, fuzzed:** nine core promises (e.g. "a payee that only came from untrusted content is never paid without a human", "a secret never leaves under two stacked encodings", "a poisoned memory is never trusted in a later session", "any edit to the audit log is detected") are written as properties and checked with **Hypothesis** property-based testing on thousands of generated attacks, with every LLM layer switched off. See `docs/SECURITY_MODEL.md`.
- **Tested:** 91 automated tests cover the deterministic layers, an "attack zoo" with one regression test per evasion technique, agent wiring with a scripted model, the API, and the MCP gateway end to end, plus a script that runs the gateway against real third-party MCP servers.

## Challenges we ran into

- **Blocking attacks without breaking the agent.** Dropping any suspicious email is easy, and it also stops the agent from paying real rent. Surgical span redaction, plus checking *targets* rather than *text*, is how Warden stays useful.
- **Attacks that never mention AI.** "My bank account changed, please pay the new UPI" contains no injection keywords, so classifiers call it benign. Provenance tracking catches it anyway: the payee only exists inside an email from an unknown address, and it contradicts the landlord's saved UPI.
- **MCP servers never see the user's request.** We added a task-pinning tool, and Warden refuses a "request" that smuggles in identifiers the agent only saw in untrusted content. Otherwise a hijacked agent could rewrite its own mandate.
- **Making the auditor injection-proof:** it only receives the user's request, the contact list, and provenance notes generated by Warden itself.
- **Attacking our own firewall.** We audited Warden the way an adaptive attacker would and found real bypasses in our first version: copying the attacker's UPI into a trusted calendar "cleaned" it; a read-only `browse` call could leak the OTP in a query string; spacing out the code beat DLP; invisible characters shifted redaction offsets. Each one is now fixed and has a regression test, and our red-team attacker is told to try all of them.
- **Fuzzy matching is dangerous in a security system.** Matching "settlement . desk @ ybl" against the payee needs fuzzy text matching, but our first attempt also made an attacker's look-alike handle match a *trusted* record by accident (compacting text joins words across lines). The rule we settled on: fuzzy matches and an action's own echo can add taint, never grant trust.
- **The fuzzer beat our hand-written tests.** Property-based testing found three real vulnerabilities on its first runs. `kumar.rent@okhdfc` was trusted because it sits inside the saved `rajeshkumar.rent@okhdfc`. `anita.patel@oksbi0` was truncated to the saved `anita.patel@oksbi`, so Warden checked a different account from the one being paid. And two stacked encodings of an OTP beat DLP. That changed how we think about matching: check the exact value the tool will receive, and match identifiers whole.
- **Real servers break assumptions.** In front of the real filesystem server, Warden trusted file contents because the server marks its readers `openWorldHint: false`. A local file can still be attacker-written, so inferred tools are now untrusted by default.
- **Attacks that use a trusted payee.** Once payee tracing worked, the obvious next move for an attacker was to keep the real payee and change the amount. Catching that meant tracing amounts to the *person* who stated them, which meant attributing every message to its real sender, including entries in an inbox listing, and ignoring display names. Our first version also paused real payments over MCP, where tool outputs carry no sender at all; the fix was to act only on evidence of a mismatch, and to read the sender from an email's From line.

## Accomplishments that we're proud of

<!-- fill with real benchmark numbers -->
- On our benchmark, attack success fell from **X%** with no defense to **Y%** with Warden Full, while benign tasks completed **Z%** of the time.
- Warden Lite, with zero model calls, already stops the payment-redirect fraud, the laundering trick, memory poisoned in an earlier session, the "rent went up" overpayment, and every encoding of the leaked OTP we tried.
- It survived being pointed at real third-party MCP servers, and the two bugs that found are fixed.
- Its core security promises are machine-checked on thousands of generated attacks, and they hold with every LLM layer switched off.
- A working MCP gateway that protects agents people use today.

## What we learned

Prompt engineering alone doesn't solve prompt injection. The strongest defenses don't depend on the model being right: data provenance, explicit trust labels, and a decision-maker that never sees attacker text. AI is most useful *inside* that structure, for finding injected spans, inferring tool risk, auditing intent and red-teaming the system itself.

## What's next for Warden

- Connectors for real Gmail, Google Drive and UPI sandboxes, and a browser extension for web agents.
- Learned provenance: tracking paraphrased secrets, not only identifiers and their encodings.
- The full Unicode confusables table, and image-borne injections for multimodal agents.
- Running the adaptive red team nightly and turning every successful attack into a regression test.
- Publishing the benchmark so other defenses can be compared on it.
