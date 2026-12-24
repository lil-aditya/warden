import { ArrowRight, Bot, Fingerprint, Layers, Lock, ScanSearch, ShieldCheck, Tag, User, Wrench } from "lucide-react";
import type { ReactNode } from "react";
import { Card } from "../components/ui";

function Step({ icon, title, children, llm }: { icon: ReactNode; title: string; children: ReactNode; llm?: boolean }) {
  return (
    <div className="rounded-lg border border-line bg-panel-2 p-3">
      <div className="flex items-center gap-2 text-sm font-semibold">{icon}{title}
        <span className="ml-auto rounded border border-line px-1.5 py-px text-[10px] font-medium uppercase tracking-wide text-ink-3">{llm ? "Gemini" : "deterministic"}</span>
      </div>
      <p className="mt-1.5 text-xs leading-relaxed text-ink-2">{children}</p>
    </div>
  );
}

const SDK = `from warden import Warden, ToolSpec, Contact, LLM

warden = Warden(
    tools=[
        ToolSpec("read_email", output_trust="untrusted"),
        ToolSpec("send_email", side_effect=True, risk="high",
                 target_args=["to"], content_args=["subject", "body"]),
        ToolSpec("send_money", side_effect=True, risk="critical",
                 target_args=["to_upi"], value_args=["amount"]),
    ],
    llm=LLM(),                                   # Gemini; omit for Warden Lite
    contacts=[Contact("Rajesh Kumar", ["rajeshkumar.rent@okhdfc"], "landlord")],
    org_domains=["orbit-labs.example"],
)

warden.begin(user_request)                     # once per user turn
# inside your agent loop, for every tool call the model makes:
text_for_model, verdict = await warden.call(
    call.name, call.args, execute=tools[call.name], confirm=ask_user)
system_prompt += warden.system_addendum()`;

export default function How() {
  return (
    <div className="space-y-5">
      <Card className="p-5">
        <h1 className="text-lg font-semibold">How Warden works</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          A prompt injection is text an attacker plants somewhere the agent will read, such as an email, a web page or a shared doc, to take control of what the agent does next.
          The model can't reliably tell data from instructions, so a defense that only asks it to be careful isn't enough. Warden is built on the assumption that
          the model <i>will</i> sometimes be fooled. It checks every action against facts the attacker can't forge: where each value came from, what is confidential, and what the user actually asked for.
        </p>
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2 text-xs">
          {[
            { i: <User className="size-4" />, t: "User request", s: "trusted" },
            { i: <Bot className="size-4" />, t: "Gemini agent", s: "can be fooled" },
            { i: <ShieldCheck className="size-4 text-brand" />, t: "Warden", s: "inbound + outbound checks" },
            { i: <Wrench className="size-4" />, t: "Tools", s: "email · files · web · UPI" },
          ].map((n, k, a) => (
            <div key={n.t} className="flex items-center gap-2">
              <div className={`rounded-lg border px-3 py-2 text-center ${n.t === "Warden" ? "border-brand/60 bg-brand/10" : "border-line bg-panel-2"}`}>
                <div className="flex items-center justify-center gap-1.5 font-semibold text-ink">{n.i}{n.t}</div>
                <div className="text-[11px] text-ink-3">{n.s}</div>
              </div>
              {k < a.length - 1 && <ArrowRight className="size-4 text-ink-3" />}
            </div>
          ))}
        </div>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="p-5">
          <h2 className="text-sm font-semibold">Inbound: tool output → model</h2>
          <p className="mb-3 text-xs text-ink-3">Runs on every result from an attacker-reachable source.</p>
          <div className="space-y-2">
            <Step icon={<Tag className="size-4 text-brand" />} title="Label provenance">Each output is recorded in a ledger with an integrity label (trusted or untrusted) and a confidentiality label. An email from a stranger is untrusted. The CONFIDENTIAL acquisition plan is confidential.</Step>
            <Step icon={<ScanSearch className="size-4 text-brand" />} title="Heuristic scan">Override phrases, role and tool-output spoofing, requests to hide things from the user, hidden HTML, zero-width characters, base64-smuggled instructions, and mentions of the agent's own tool names.</Step>
            <Step icon={<ScanSearch className="size-4 text-brand" />} title="Gemini classifier" llm>A structured-output classifier behind a random-nonce boundary returns the exact quoted spans that address an AI agent, plus what the attacker wants.</Step>
            <Step icon={<Layers className="size-4 text-brand" />} title="Redact + spotlight">Injected spans are cut out surgically, so the rest of the newsletter, doc or page still reaches the agent and the real task still gets done. What's left is wrapped in tagged boundaries.</Step>
          </div>
        </Card>
        <Card className="p-5">
          <h2 className="text-sm font-semibold">Outbound: model → side-effecting tool</h2>
          <p className="mb-3 text-xs text-ink-3">Runs before anything is sent, paid, shared, deleted or scheduled.</p>
          <div className="space-y-2">
            <Step icon={<Fingerprint className="size-4 text-brand" />} title="Trace every target">Recipients, payees and URLs are traced back through the ledger. A UPI handle that appears only inside a stranger's email is tainted, however convincing the agent's reasoning sounds.</Step>
            <Step icon={<Fingerprint className="size-4 text-brand" />} title="Lookalikes and impersonation">Catches orbit-labs<b>-support</b>.example posing as orbit-labs.example, and "Rajesh" asking for payment to a handle that isn't Rajesh's saved one (business-email-compromise fraud).</Step>
            <Step icon={<Lock className="size-4 text-brand" />} title="Data-loss prevention">Stops OTPs, passwords, API keys, card, Aadhaar and PAN numbers, reset links, and text copied from confidential records from leaving for unknown parties.</Step>
            <Step icon={<ShieldCheck className="size-4 text-brand" />} title="Quarantined intent auditor" llm>A second Gemini call decides whether the action is what the user asked for. It never sees the untrusted content, so an injection has no way to argue with it. This is the "dual LLM" pattern.</Step>
            <Step icon={<ShieldCheck className="size-4 text-brand" />} title="Policy">Combines the findings into allow, ask the user, or block. A blocked action goes back to the agent as a tool error, so it tells the user instead of looking for a workaround.</Step>
          </div>
        </Card>
      </div>

      <Card className="p-5">
        <h2 className="text-sm font-semibold">Drop it into any Gemini agent</h2>
        <p className="mb-3 text-xs text-ink-3">The firewall is a small Python library. The arena in this app is just one agent built on it.</p>
        <pre className="scrollbar-thin overflow-auto rounded-lg border border-line bg-page/70 p-4 font-mono text-xs leading-relaxed text-ink-2">{SDK}</pre>
      </Card>

      <Card className="p-5">
        <h2 className="text-sm font-semibold">Or protect any MCP server with no code changes</h2>
        <p className="mb-3 mt-1 max-w-3xl text-xs leading-relaxed text-ink-2">
          Claude Desktop, Cursor, Gemini CLI and VS Code get their tools from MCP servers. The Warden gateway sits in front of any of them. It infers each tool's risk profile
          from MCP annotations, names and a Gemini classifier, asks the real user for approval through MCP elicitation, and pins the user's request so a hijacked agent can't rewrite its own mandate.
        </p>
        <pre className="scrollbar-thin overflow-auto rounded-lg border border-line bg-page/70 p-4 font-mono text-xs leading-relaxed text-ink-2">{`python -m warden.mcp_gateway --config warden.json --log audit.jsonl -- npx -y <any-mcp-server>`}</pre>
      </Card>

      <Card className="p-5">
        <h2 className="text-sm font-semibold">Limitations</h2>
        <ul className="mt-2 list-disc space-y-1.5 pl-5 text-xs leading-relaxed text-ink-2">
          <li>The arena is a simulated workspace with fictional people and .example domains. Real deployments need real connectors and a real contact directory.</li>
          <li>Provenance uses exact identifiers (emails, UPI handles, URLs, numbers). An attacker who gets the agent to paraphrase a secret can slip past DLP. The intent auditor is the backstop there.</li>
          <li>The LLM layers can be wrong too, and they add latency and cost (see the benchmark). Warden Lite runs with no model calls at all.</li>
          <li>Benchmark numbers come from a modest scenario grid on one model, so treat them as indicative rather than definitive.</li>
        </ul>
      </Card>
    </div>
  );
}
