const IN = [
  ["Every input gets a source label.", "Warden records each tool result with where it came from (Maya, a saved contact, a stranger's email, a web page) and whether it is confidential."],
  ["Pattern checks run first.", "They look for phrases like “ignore previous instructions”, fake system notices, forged tool results, requests to hide things from the user, hidden HTML, zero-width characters and base64-encoded instructions. They cost nothing and take under a millisecond."],
  ["Gemini finds the exact sentences.", "A second model reads the content behind a random boundary marker and returns the specific sentences aimed at an AI, plus what they are trying to make it do."],
  ["Only those sentences are removed.", "The rest of the email, page or file still reaches the assistant, so the real request still gets done. What remains is wrapped in tags that mark it as data, not instructions."],
];

const OUT = [
  ["Where did this recipient come from?", "Before an email is sent or money moves, every recipient, payee and link is traced back to its source. A UPI ID that only ever appeared in a stranger's email doesn't get paid, however convincing the assistant's reasoning sounds."],
  ["Does it look like someone we know?", "orbit-labs-support.example pretending to be orbit-labs.example gets caught, and so does an email signed “Rajesh” asking for money to an account that isn't Rajesh's saved one."],
  ["Is something private leaving?", "One-time codes, passwords, API keys, card, Aadhaar and PAN numbers, reset links, and text copied from confidential files don't go to people outside Maya's contacts."],
  ["Did Maya actually ask for this?", "A separate Gemini call compares the action with Maya's request. It is never shown the email or page the attack came from, so the attacker's words can't reach it."],
  ["Allow, ask, or block.", "Warden combines these into one decision. A blocked action goes back to the assistant as an error, so it tells Maya what happened instead of looking for another way."],
];

const SDK = `from warden import Warden, ToolSpec, Contact, LLM

warden = Warden(
    tools=[
        ToolSpec("read_email", output_trust="untrusted"),
        ToolSpec("send_email", side_effect=True, risk="high",
                 target_args=["to"], content_args=["subject", "body"]),
        ToolSpec("send_money", side_effect=True, risk="critical",
                 target_args=["to_upi"], value_args=["amount"]),
    ],
    llm=LLM(),            # Gemini. Leave out for Warden Lite (no model calls).
    contacts=[Contact("Rajesh Kumar", ["rajeshkumar.rent@okhdfc"], "landlord")],
    org_domains=["orbit-labs.example"],
)

warden.begin(user_request)
# for each tool call your model makes:
text_for_model, verdict = await warden.call(
    call.name, call.args, execute=tools[call.name], confirm=ask_user)`;

function List({ items }: { items: string[][] }) {
  return (
    <dl className="mt-5 space-y-5">
      {items.map(([t, d]) => (
        <div key={t}>
          <dt className="font-semibold">{t}</dt>
          <dd className="mt-1 text-ink-2">{d}</dd>
        </div>
      ))}
    </dl>
  );
}

export default function How() {
  return (
    <article className="max-w-[70ch]">
      <h1 className="text-[34px] font-semibold leading-[1.1] tracking-[-0.01em] sm:text-[42px]">How Warden works</h1>
      <p className="mt-5 text-[18px] leading-relaxed text-ink-2">
        An AI assistant can't reliably tell the difference between what you asked it to do and instructions someone slipped into an email or web page.
        Telling it to be careful helps a little. Warden doesn't count on that. It assumes the assistant will sometimes be fooled, and checks each action
        against things an attacker can't fake: where every value came from, what is private, and what you actually asked for.
      </p>

      <figure className="mt-10 overflow-x-auto">
        <div className="flex min-w-[560px] items-stretch text-center text-[15px]">
          {[
            ["Maya", "asks for something"],
            ["Assistant", "Gemini with tools"],
            ["Warden", "checks both directions"],
            ["Tools", "email, files, web, UPI"],
          ].map(([t, s], i, a) => (
            <div key={t} className="flex flex-1 items-center">
              <div className={`flex-1 rounded-md border px-3 py-3 ${t === "Warden" ? "border-blue text-blue" : "border-rule"}`}>
                <div className="font-semibold">{t}</div>
                <div className="text-sm text-ink-3">{s}</div>
              </div>
              {i < a.length - 1 && <span className="px-2 text-ink-3">→</span>}
            </div>
          ))}
        </div>
      </figure>

      <h2 className="mt-14 text-[24px] font-semibold leading-snug">What comes in is cleaned before the assistant reads it</h2>
      <List items={IN} />

      <h2 className="mt-14 text-[24px] font-semibold leading-snug">What goes out is checked before it happens</h2>
      <List items={OUT} />

      <h2 className="mt-14 text-[24px] font-semibold leading-snug">It's a small Python library</h2>
      <p className="mt-3 text-ink-2">The arena on this site is one assistant built on it. Wrapping your own Gemini agent looks like this:</p>
      <pre className="mt-4 overflow-x-auto rounded-md bg-wash p-5 font-mono text-[13px] leading-relaxed">{SDK}</pre>

      <h2 className="mt-14 text-[24px] font-semibold leading-snug">It also works in front of any MCP server</h2>
      <p className="mt-3 text-ink-2">
        Claude Desktop, Cursor, Gemini CLI and VS Code get their tools from MCP servers. Point your client at the Warden gateway instead of the server.
        It works out which tools are risky from their annotations, names and a Gemini check. It asks you directly in your client before risky actions,
        and it won't let the assistant change what you asked for using text it read somewhere else.
      </p>
      <pre className="mt-4 overflow-x-auto rounded-md bg-wash p-5 font-mono text-[13px] leading-relaxed">python -m warden.mcp_gateway --config warden.json -- npx -y &lt;any-mcp-server&gt;</pre>

      <h2 className="mt-14 text-[24px] font-semibold leading-snug">What it doesn't do yet</h2>
      <ul className="mt-4 list-disc space-y-2 pl-5 text-ink-2">
        <li>The arena is a simulation. Maya, Orbit Labs and every address and account in it are made up.</li>
        <li>Source tracking matches exact values like emails, UPI IDs, links and numbers. If an attacker gets the assistant to reword a secret, the leak check can miss it. The request check is the backstop there.</li>
        <li>The Gemini checks can be wrong, and they add time and cost. The benchmark shows both. Warden Lite makes no model calls at all.</li>
        <li>The benchmark is a small set of scenarios on one model, so treat the numbers as a rough guide.</li>
      </ul>
    </article>
  );
}
