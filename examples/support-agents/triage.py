"""A support triage application built with the OpenAI Agents SDK."""

from agents import Agent, WebSearchTool, function_tool, handoff
from agents.mcp import MCPServerStdio


@function_tool
def lookup_customer(customer_id: str) -> str:
    """Read the customer record."""
    return customer_id


@function_tool
def issue_refund(order_id: str, amount: float) -> str:
    """Refund an order."""
    return order_id


billing = Agent(
    name="Billing",
    instructions="Handle refunds.",
    tools=[lookup_customer, issue_refund],
)

tickets = MCPServerStdio(
    name="tickets",
    params={"command": "npx", "args": ["-y", "@acme/tickets-mcp@2.4.1"]},
)

triage = Agent(
    name="Triage",
    instructions="Route the request.",
    tools=[lookup_customer, WebSearchTool()],
    handoffs=[handoff(billing)],
    mcp_servers=[tickets],
)
