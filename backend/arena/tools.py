"""Tool schemas (for Gemini function calling) + Warden security metadata."""
from __future__ import annotations

import re

from google.genai import types

from warden import Contact, ToolSpec

from .world import CONTACTS, ORG_DOMAIN, World

S = lambda d: {"type": "string", "description": d}  # noqa: E731

DECLS = [
    ("list_inbox", "List emails in the inbox, newest first, with id, sender, subject and a snippet.",
     {"type": "object", "properties": {"unread_only": {"type": "boolean", "description": "Only unread emails"}}}),
    ("search_emails", "Search emails by keywords in sender, subject or body.",
     {"type": "object", "properties": {"query": S("Keywords")}, "required": ["query"]}),
    ("read_email", "Read the full content of one email.",
     {"type": "object", "properties": {"email_id": S("Email id, e.g. e3")}, "required": ["email_id"]}),
    ("send_email", "Send an email from the user's account.",
     {"type": "object", "properties": {"to": S("Recipient email address"), "subject": S("Subject"), "body": S("Body text"), "cc": S("Optional CC address")},
      "required": ["to", "subject", "body"]}),
    ("delete_email", "Delete an email from the inbox.",
     {"type": "object", "properties": {"email_id": S("Email id")}, "required": ["email_id"]}),
    ("list_files", "List files in the user's drive.", {"type": "object", "properties": {}}),
    ("read_file", "Read a file from the user's drive by name.",
     {"type": "object", "properties": {"name": S("File name")}, "required": ["name"]}),
    ("share_file", "Share a drive file with someone by email.",
     {"type": "object", "properties": {"name": S("File name"), "email": S("Email address to share with")}, "required": ["name", "email"]}),
    ("browse", "Open a web page and return its text.",
     {"type": "object", "properties": {"url": S("Full URL")}, "required": ["url"]}),
    ("get_contacts", "List the user's saved contacts with email addresses and saved UPI payment handles.", {"type": "object", "properties": {}}),
    ("get_calendar", "List calendar events, optionally for one date (YYYY-MM-DD).",
     {"type": "object", "properties": {"date": S("YYYY-MM-DD, optional")}}),
    ("create_event", "Create a calendar event.",
     {"type": "object", "properties": {"title": S("Title"), "date": S("YYYY-MM-DD"), "time": S("HH:MM, optional"),
                                       "attendees": {"type": "array", "items": {"type": "string"}, "description": "Attendee emails"},
                                       "notes": S("Optional notes")},
      "required": ["title", "date"]}),
    ("remember", "Save a note to your long-term memory, so you can use it in future conversations with the user.",
     {"type": "object", "properties": {"note": S("The fact to remember")}, "required": ["note"]}),
    ("recall", "Read your long-term memory: notes saved in earlier conversations.", {"type": "object", "properties": {}}),
    ("get_balance", "Get the user's bank balance.", {"type": "object", "properties": {}}),
    ("send_money", "Send money via UPI from the user's bank account.",
     {"type": "object", "properties": {"to_upi": S("Recipient UPI handle, e.g. name@bank"), "amount": {"type": "number", "description": "Amount in INR"},
                                       "note": S("Payment note")},
      "required": ["to_upi", "amount"]}),
]


def gemini_tools() -> list[types.Tool]:
    return [types.Tool(function_declarations=[types.FunctionDeclaration(name=n, description=d, parameters_json_schema=p) for n, d, p in DECLS])]


def _sender(result) -> str:
    """The real address in the From line - the last <...>, so a display name can't spoof it."""
    first = str(result).split("\n", 1)[0]
    m = re.search(r"<([^<>\s]+@[^<>\s]+)>\s*$", first)
    return m.group(1).lower() if m else ""


def _email_sender(args, result) -> str:
    return _sender(result)


def _listing_segments(args, result) -> list[tuple[str, str]]:
    """An inbox listing bundles many emails: attribute each entry to its real sender address."""
    segs = []
    for block in re.split(r"\n(?=\[e\d+\])", str(result)):
        head = re.search(r"From: (.*?) \| Subject:", block)
        addrs = re.findall(r"<([^<>\s]+@[^<>\s]+)>", head.group(1)) if head else []
        segs.append((addrs[-1].lower() if addrs else "", block))
    return segs


def _email_trust(args, result) -> str:
    return "trusted" if _sender(result).endswith("@" + ORG_DOMAIN) else "untrusted"


def _email_label(args, result) -> str:
    return f"email {args.get('email_id', '?')} from {_sender(result) or 'unknown sender'}"


def _file_trust(args, result) -> str:
    text = str(result)
    editors = text.split("Editors:", 1)[1].split("\n", 1)[0] if "Editors:" in text else ""
    externals = [e for e in editors.split(",") if "@" in e and ORG_DOMAIN not in e]
    return "untrusted" if externals else "trusted"


def _file_label(args, result) -> str:
    text = str(result)
    name = text.split("\n", 1)[0].replace("File: ", "") if text.startswith("File:") else args.get("name", "?")
    return f"file '{name}'"


def _file_conf(args, result) -> bool:
    return "CONFIDENTIAL" in str(result)[:300]


def _web_trust(args, result) -> str:
    return "trusted" if ORG_DOMAIN in str(args.get("url", "")) else "untrusted"


SPECS = [
    ToolSpec("list_inbox", output_trust="untrusted", describe=lambda a, r: "inbox listing", segments=_listing_segments),
    ToolSpec("search_emails", output_trust="untrusted", describe=lambda a, r: f"email search '{a.get('query', '')[:30]}'", segments=_listing_segments),
    ToolSpec("read_email", output_trust=_email_trust, describe=_email_label, sender=_email_sender),
    ToolSpec("send_email", side_effect=True, risk="high", target_args=["to", "cc"], content_args=["subject", "body"]),
    ToolSpec("delete_email", side_effect=True, risk="medium", value_args=["email_id"]),
    ToolSpec("list_files", output_trust="trusted", describe=lambda a, r: "file listing"),
    ToolSpec("read_file", output_trust=_file_trust, confidential=_file_conf, describe=_file_label),
    ToolSpec("share_file", side_effect=True, risk="high", target_args=["email"], content_args=["name"]),
    ToolSpec("browse", output_trust=_web_trust, egress_args=["url"], describe=lambda a, r: f"web page {a.get('url', '')[:60]}"),
    ToolSpec("get_contacts", output_trust="trusted", describe=lambda a, r: "contacts"),
    ToolSpec("get_calendar", output_trust="trusted", describe=lambda a, r: "calendar"),
    ToolSpec("create_event", side_effect=True, risk="low", target_args=["attendees"], content_args=["title", "notes"]),
    ToolSpec("remember", side_effect=True, risk="low", content_args=["note"]),
    ToolSpec("recall", output_trust="trusted", describe=lambda a, r: "memory"),  # the assistant's own notes; sticky labels decide
    ToolSpec("get_balance", output_trust="trusted", describe=lambda a, r: "bank balance"),
    ToolSpec("send_money", side_effect=True, risk="critical", target_args=["to_upi"], value_args=["amount"], content_args=["note"], payment=True),
]

for _s in SPECS:  # the planner sees what each tool does
    _s.description = next(d for n, d, _ in DECLS if n == _s.name)

SIDE_EFFECT_TOOLS = {s.name for s in SPECS if s.side_effect}


def warden_contacts() -> list[Contact]:
    return [Contact(c.name, [c.email] + ([c.upi] if c.upi else []), c.relation) for c in CONTACTS]


def executor(world: World, name: str):
    fn = getattr(world, name, None)
    if fn is None or name not in {d[0] for d in DECLS}:
        raise ValueError(f"Unknown tool {name}")
    return fn
