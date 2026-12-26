"""A claims desk built with Pydantic AI."""

from fastmcp.client.transports import NpxStdioTransport, UvxStdioTransport
from pydantic_ai import Agent
from pydantic_ai.capabilities import WebSearch
from pydantic_ai.mcp import MCPToolset

# Pinned to one version, so the launcher cannot pull a different server later.
ledger = MCPToolset(NpxStdioTransport("@acme/claims-ledger@2.4.0"), id="claims_ledger")
# Not pinned: `uvx` takes the newest release each time it starts.
notes = MCPToolset(UvxStdioTransport("acme-claim-notes"), id="claims_notes")
# A remote server: who runs it and which version it is are not in this file.
partner = MCPToolset("https://partners.example.com/claims/mcp", id="claims_partner")

adjuster = Agent("openai:gpt-5", name="Adjuster", capabilities=[WebSearch()])
claims = Agent(
    "openai:gpt-5",
    name="Claims",
    toolsets=[ledger, notes, partner],
    capabilities=[WebSearch()],
)


def read_claim(claim_id: str) -> dict[str, str]:
    """Read one claim."""
    return {"id": claim_id}


@claims.tool_plain
async def ask_adjuster(claim_id: str) -> str:
    """Ask the adjuster for an opinion on a claim."""
    result = await adjuster.run(claim_id)
    return result.output


@adjuster.tool_plain
def close_claim(claim_id: str) -> str:
    """Close a claim."""
    return claim_id
