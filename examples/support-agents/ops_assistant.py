"""An internal operations assistant built with the Claude Agent SDK."""

from claude_agent_sdk import (
    AgentDefinition,
    ClaudeAgentOptions,
    ClaudeSDKClient,
    create_sdk_mcp_server,
    query,
    tool,
)


@tool("lookup_order", "Read an order.", {"order_id": str})
async def lookup_order(args: dict) -> dict:
    return {"content": []}


@tool("cancel_order", "Cancel an order.", {"order_id": str})
async def cancel_order(args: dict) -> dict:
    return {"content": []}


fulfilment = create_sdk_mcp_server(name="fulfilment", tools=[lookup_order, cancel_order])

# Reads files and fetches pages, and hands code review to a subagent that may only read. The
# conversation is stored under one fixed id, so every run of the assistant continues it.
ops = ClaudeAgentOptions(
    tools=["Read", "Grep", "WebFetch"],
    # Servers of .mcp.json are named the same way as the server above.
    allowed_tools=[
        "Read",
        "Grep",
        "mcp__fulfilment__lookup_order",
        "mcp__tickets__delete_ticket",
        "mcp__web-search__fetch",
    ],
    mcp_servers={
        "fulfilment": fulfilment,
        "runbooks": {"type": "http", "url": "https://runbooks.example.com/mcp"},
    },
    agents={
        "reviewer": AgentDefinition(
            description="Reviews a change.", prompt="Review the change.", tools=["Read", "Grep"]
        ),
    },
    resume="ops-assistant",
)

# No tool list, so the assistant has the default tools, which include a shell and file writes. The
# conversation to resume is chosen by the caller, so whose conversation it is stays unknown.
helper = ClaudeAgentOptions(
    allowed_tools=["Bash(git status:*)"],
    resume=None,
)


def resumed(session: str) -> ClaudeAgentOptions:
    resumed = ClaudeAgentOptions(tools=["Read"], resume=session)
    return resumed


async def ask(question: str) -> None:
    async for _ in query(prompt=question, options=ops):
        pass
    async with ClaudeSDKClient(options=helper) as client:
        await client.query(question)
