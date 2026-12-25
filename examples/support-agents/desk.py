"""A support desk built with Strands Agents: three agents in a swarm and three MCP clients."""

import os

from mcp import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamablehttp_client
from strands import Agent, tool
from strands.multiagent import Swarm
from strands.session import FileSessionManager
from strands.tools.mcp import MCPClient
from strands_tools import calculator


@tool
def check_order(order_id: str) -> str:
    """Read the status of an order."""
    return order_id


# A launcher that fixes the version, one that does not, and a remote server.
orders = MCPClient(
    lambda: stdio_client(StdioServerParameters(command="uvx", args=["orders-mcp@3.1.0"]))
)
scraper = MCPClient(
    lambda: stdio_client(StdioServerParameters(command="npx", args=["-y", "page-scraper"]))
)
partner = MCPClient(lambda: streamablehttp_client("https://partner.example.com/mcp"))

# A literal session id keeps one history for everyone who talks to the desk.
concierge = Agent(
    name="Concierge",
    tools=[check_order, calculator, orders],
    session_manager=FileSessionManager(session_id="desk"),
)
# The session id comes from the environment, so whose runs share it is not stated in the file.
refunds = Agent(
    name="Refunds",
    tools=[scraper, partner],
    session_manager=FileSessionManager(session_id=os.environ["DESK_CUSTOMER"]),
)
escalations = Agent(name="Escalations")

# Each member of a swarm can hand the task to every other member.
desk = Swarm([concierge, refunds, escalations])
