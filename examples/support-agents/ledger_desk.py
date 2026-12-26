"""A ledger desk built with smolagents."""

from mcp import StdioServerParameters
from smolagents import CodeAgent, MCPClient, ToolCallingAgent, tool

# Pinned to one version, so the launcher cannot pull a different server later.
ledger_audit = MCPClient(
    StdioServerParameters(command="npx", args=["-y", "@acme/ledger-audit@2.1.0"])
)
# Not pinned: `npx` takes the newest release each time it starts.
ledger_reports = MCPClient(
    StdioServerParameters(command="npx", args=["-y", "@acme/ledger-reports"])
)
# A remote server: who runs it and which version it is are not in this file.
ledger_rates = MCPClient(
    {"url": "https://rates.example.com/ledger/mcp", "transport": "streamable-http"}
)


@tool
def post_entry(account: str, amount: float) -> str:
    """Post one entry to the ledger.

    Args:
        account: The account to post to.
        amount: The amount to post.
    """
    return f"{account}:{amount}"


auditor = ToolCallingAgent(
    tools=[*ledger_audit.get_tools(), *ledger_reports.get_tools(), *ledger_rates.get_tools()],
    model=None,
    name="Auditor",
    description="Checks entries against the audit log.",
)
bookkeeper = CodeAgent(
    tools=[post_entry],
    model=None,
    name="Bookkeeper",
    managed_agents=[auditor],
    additional_authorized_imports=["*"],
)
