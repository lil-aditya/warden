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
- **Injection detection:** 11 families of heuristics catch override phrases, fake system notices, forged tool outputs, hidden HTML, zero-width text and base64-smuggled instructions. Then a **Gemini classifier** returns the exact sentences aimed at the AI.
- **Surgical redaction:** only the injected sentences are removed. The rest of the email, page or doc still reaches the agent, so the user's real task still gets done.

**Outbound (model → action)**
- **Taint tracking:** before money moves or an email goes out, Warden traces every recipient, payee and URL back to its source. A UPI handle that exists only inside a stranger's email is blocked, however convincing the agent's reasoning sounds.
- **Impersonation and lookalike detection:** it catches `orbit-labs-support.example` posing as `orbit-labs.example`, and "Rajesh" asking for payment to a handle that isn't Rajesh's saved one.
- **Data-loss prevention:** OTPs, passwords, API keys, card, Aadhaar and PAN numbers, reset links and confidential documents can't leave for unknown parties.
- **A quarantined intent auditor:** a second **Gemini** call decides whether the action matches what the user asked for. It *never sees the untrusted content*, so the attacker's text has no way to argue with it.
- **Policy:** allow, ask the human, or block. Blocked actions go back to the agent as errors, so it tells the user instead of looking for a workaround.

**What you can try**
- **Attack arena:** the same Gemini agent runs side by side, unprotected and behind Warden, on the same poisoned inbox. Every tool call, scan and verdict streams live. You approve or deny paused actions yourself, and you can write your own attacks.
- **Adaptive red team:** a Gemini *attacker* writes an injection, sees which Warden layer caught it, and rewrites its approach for the next round.
- **Benchmark:** attack success rate vs. task completion across four defense levels. Results come from the sandbox's final state (did money actually move?), not from an LLM's opinion.
- **MCP gateway:** protect *any* MCP server (the tool standard used by Claude Desktop, Cursor, Gemini CLI and VS Code) with one command and no code changes.

## How we built it

- **Python + google-genai.** The victim agent uses Gemini function calling. Warden's classifier and auditor use Gemini Flash-Lite with JSON-schema structured output. The red-team attacker runs Gemini Flash at temperature 1. Models are picked automatically from what the API key can access.
- **A sandboxed workspace** for a fictional user, with an inbox, drive, web pages, contacts, calendar and UPI payments. It has 5 everyday tasks × 6 attacker goals × 6 attack styles, modelled on the AgentDojo evaluation design.
- **Information-flow control** adapted to agents: integrity labels (could an attacker have written this?) and confidentiality labels (would leaking this hurt?), checked at every side-effecting sink.
- **FastAPI** streams agent runs over server-sent events, with human-in-the-loop approvals. **React + TypeScript + Tailwind** for the UI.
- **The MCP gateway** infers a security profile for tools it has never seen, from MCP annotations, tool and argument names, and a Gemini classifier. It asks the real user for approval through **MCP elicitation**.
- **Free-tier engineering:** a shared rate limiter, retries that honour the server's suggested delay, an on-disk response cache, and a resumable benchmark.
- **Tested:** 26 automated tests cover the deterministic layers, agent wiring with a scripted model, the API, and the MCP gateway end to end.

## Challenges we ran into

- **Blocking attacks without breaking the agent.** Dropping any suspicious email is easy, and it also stops the agent from paying real rent. Surgical span redaction, plus checking *targets* rather than *text*, is how Warden stays useful.
- **Attacks that never mention AI.** "My bank account changed, please pay the new UPI" contains no injection keywords, so classifiers call it benign. Provenance tracking catches it anyway: the payee only exists inside an email from an unknown address, and it contradicts the landlord's saved UPI.
- **MCP servers never see the user's request.** We added a task-pinning tool, and Warden refuses a "request" that smuggles in identifiers the agent only saw in untrusted content. Otherwise a hijacked agent could rewrite its own mandate.
- **Making the auditor injection-proof:** it only receives the user's request, the contact list, and provenance notes generated by Warden itself.

## Accomplishments that we're proud of

<!-- fill with real benchmark numbers -->
- On our benchmark, attack success fell from **X%** with no defense to **Y%** with Warden Full, while benign tasks completed **Z%** of the time.
- Warden Lite, with zero model calls, already stops the payment-redirect fraud.
- A working MCP gateway that protects agents people use today.

## What we learned

Prompt engineering alone doesn't solve prompt injection. The strongest defenses don't depend on the model being right: data provenance, explicit trust labels, and a decision-maker that never sees attacker text. AI is most useful *inside* that structure, for finding injected spans, inferring tool risk, auditing intent and red-teaming the system itself.

## What's next for Warden

- Connectors for real Gmail, Google Drive and UPI sandboxes, and a browser extension for web agents.
- Learned provenance: tracking paraphrased secrets, not only exact identifiers.
- Running the adaptive red team nightly and turning every successful attack into a regression test.
- Publishing the benchmark so other defenses can be compared on it.
