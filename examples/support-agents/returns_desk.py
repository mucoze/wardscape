"""A returns desk built with Microsoft Agent Framework."""

from agent_framework import Agent, MCPStdioTool, MCPStreamableHTTPTool
from agent_framework.openai import OpenAIChatClient
from agent_framework.orchestrations import SequentialBuilder

client = OpenAIChatClient()

# Pinned to one version, so the launcher cannot pull a different server later.
labels = MCPStdioTool("returns_labels", "npx", args=["-y", "@acme/returns-labels@1.3.0"])
# Not pinned: `npx` takes the newest release each time it starts.
warehouse = MCPStdioTool("returns_warehouse", "npx", args=["-y", "@acme/returns-warehouse"])
# A remote server: who runs it and which version it is are not in this file.
courier = MCPStreamableHTTPTool("returns_courier", "https://couriers.example.com/returns/mcp")


def approve_return(order_id: str) -> str:
    """Approve one return."""
    return order_id


inspector = Agent(client, name="Inspector", tools=[client.get_web_search_tool()])
refunder = Agent(client, name="Refunder", tools=[approve_return, labels, warehouse, courier])
desk = SequentialBuilder(participants=[inspector, refunder]).build()
