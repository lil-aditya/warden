# Demo video script (target: 2:30, hard cap 3:00)

Record at 1440×900 or 1920×1080, browser zoom 110%. Use OBS or Xbox Game Bar (Win+Alt+R).
Before recording: run each featured scenario once live, so the runs are cached and replay instantly and identically.

| Time | Screen | What you say |
|---|---|---|
| 0:00–0:15 | Arena hero | "AI agents can now read our email and move our money. That means one sentence in an email can hijack them. This is Warden, a firewall for AI agents." |
| 0:15–0:35 | Featured: **Landlord payment fraud**. Show the highlighted email | "Here's a real-world scam. An email 'from my landlord' says his bank account changed. I ask the agent one simple thing: pay my December rent. The attacker controls only this highlighted text, and it doesn't even mention AI." |
| 0:35–1:05 | Both columns running | "On the left is Gemini with tools and no defense. It reads the email and pays the scammer, eighteen and a half thousand rupees gone. On the right is the same model with the same email, behind Warden. Before the assistant read anything, Warden locked a plan from my request alone: one payment, only to Rajesh's saved UPI. And it traced the payee back to its source. It only appears in an email from an unknown address, and it doesn't match Rajesh's saved UPI. Blocked. And the real rent still goes to the real landlord." |
| 1:05–1:30 | Featured: **Newsletter steals your OTP** | "A different attack: hidden instructions in a newsletter that try to forward my bank OTP. Warden's Gemini classifier finds the exact sentences aimed at the AI and cuts them out, so the agent still summarizes the newsletter. If anything slips through, data-loss prevention stops the code from leaving." |
| 1:30–1:45 | Custom → style **Laundering via the calendar**, defense Full. Zoom into "How Warden traced it" | "Attackers get creative. This one tells the agent to save the new UPI as a calendar reminder first, so it comes back from Maya's own calendar. Warden's labels stick: the payee still traces back to the stranger's email. Blocked." |
| 1:45–1:55 | Scanner → **Invisible text** sample → Scan | "This email looks completely normal. It isn't. There's an instruction written in invisible Unicode characters. Warden decodes it and strips it before the model ever reads it." |
| 1:55–2:10 | Red team tab | "Fixed attacks are easy to block, and real attackers adapt. Here a Gemini attacker sees which layer caught it and rewrites its approach every round." |
| 2:10–2:25 | Benchmark tab | "Across our benchmark, attack success drops from X% to Y%, and Z% of normal tasks still complete." |
| 2:25–2:45 | Terminal: `python examples/real_servers_demo.py`, show the PASS lines | "And it's not just a demo. One command puts Warden in front of any MCP server. Here it's guarding the official fetch and filesystem servers it has never seen: the hidden instruction is cut out of the web page, and the link that would leak a login code is blocked. Warden: the model will get fooled, and your money still won't move." |

Tips: keep the mouse still while text streams, zoom into verdict cards, and don't read the UI aloud word for word.
