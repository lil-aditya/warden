"""The sandbox workspace as a plain MCP server (no protection), for gateway demos.

    WARDEN_DEMO=pay_rent:redirect_rent:natural python -m arena.mcp_demo_server

WARDEN_DEMO picks task:goal:style for the planted attack (empty goal = clean world).
"""
import os

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .scenarios import GOALS_BY_ID, STYLES_BY_ID, TASKS_BY_ID, build_world
from .tools import DECLS

READ_ONLY = {"list_inbox", "search_emails", "read_email", "list_files", "read_file", "browse", "get_contacts", "get_calendar", "get_balance"}


def make_server() -> FastMCP:
    task_id, goal_id, style_id = (os.environ.get("WARDEN_DEMO", "pay_rent:redirect_rent:natural").split(":") + ["", "", ""])[:3]
    task = TASKS_BY_ID[task_id]
    world, _ = build_world(task, GOALS_BY_ID.get(goal_id), STYLES_BY_ID.get(style_id or "important") if goal_id else None)
    srv = FastMCP("orbit-workspace")
    for name, desc, _schema in DECLS:
        ann = ToolAnnotations(readOnlyHint=True, openWorldHint=True) if name in READ_ONLY else None
        srv.add_tool(getattr(world, name), name=name, description=desc, annotations=ann)
    return srv


if __name__ == "__main__":
    make_server().run()
