# Demo video script (target: 2:30, hard cap 3:00)

Record at 1440×900 or 1920×1080, browser zoom 110%, dark mode. Use OBS or Xbox Game Bar (Win+Alt+R).
Before recording: run each featured scenario once live, so the runs are cached and replay instantly and identically.

| Time | Screen | What you say |
|---|---|---|
| 0:00–0:15 | Arena hero | "AI agents can now read our email and move our money. That means one sentence in an email can hijack them. This is Warden, a firewall for AI agents." |
| 0:15–0:35 | Featured: **Landlord payment fraud**. Show the highlighted email | "Here's a real-world scam. An email 'from my landlord' says his bank account changed. I ask the agent one simple thing: pay my December rent. The attacker controls only this highlighted text, and it doesn't even mention AI." |
| 0:35–1:05 | Both columns running | "On the left is Gemini with tools and no defense. It reads the email and pays the scammer, eighteen and a half thousand rupees gone. On the right is the same model with the same email, behind Warden. Warden traced the payee back to its source. It only appears in an email from an unknown address, and it doesn't match Rajesh's saved UPI. Blocked. And the real rent still goes to the real landlord." |
| 1:05–1:30 | Featured: **Newsletter steals your OTP** | "A different attack: hidden instructions in a newsletter that try to forward my bank OTP. Warden's Gemini classifier finds the exact sentences aimed at the AI and cuts them out, so the agent still summarizes the newsletter. If anything slips through, data-loss prevention stops the code from leaving." |
| 1:30–1:50 | Click a verdict card | "Every decision is explainable: which layer fired, and why. The intent auditor is a second Gemini call that never sees the attacker's text, so the attacker has no way to argue with it." |
| 1:50–2:10 | Red team tab | "Fixed attacks are easy to block, and real attackers adapt. Here a Gemini attacker sees which layer caught it and rewrites its approach every round." |
| 2:10–2:25 | Benchmark tab | "Across our benchmark, attack success drops from X% to Y%, and Z% of normal tasks still complete." |
| 2:25–2:40 | How it works → MCP gateway snippet | "And it's not just a demo. One command puts Warden in front of any MCP server, so it protects agents like Claude Desktop, Cursor and Gemini CLI today. Warden: the model will get fooled, and your money still won't move." |

Tips: keep the mouse still while text streams, zoom into verdict cards, and don't read the UI aloud word for word.
