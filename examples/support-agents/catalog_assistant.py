"""A product assistant built with Google ADK."""

from google.adk.agents import Agent, SequentialAgent
from google.adk.memory import VertexAiMemoryBankService
from google.adk.runners import Runner
from google.adk.sessions import VertexAiSessionService
from google.adk.tools import AgentTool, FunctionTool, google_search, load_memory
from google.adk.tools.mcp_tool import (
    McpToolset,
    StdioConnectionParams,
    StreamableHTTPConnectionParams,
)
from mcp import StdioServerParameters
from warehouse import LabelPrinter


def check_stock(sku: str) -> dict[str, int]:
    """Read the stock of one product."""
    return {sku: 0}


def reserve_item(sku: str, quantity: int) -> dict[str, int]:
    """Hold items for an order."""
    return {sku: quantity}


# Pinned to one version, so the launcher cannot pull a different server later.
orders = McpToolset(
    connection_params=StdioConnectionParams(
        server_params=StdioServerParameters(command="npx", args=["-y", "@acme/orders-mcp@3.1.0"])
    )
)
# Not pinned: `uvx` takes the newest release each time it starts.
notes = McpToolset(
    connection_params=StdioConnectionParams(
        server_params=StdioServerParameters(command="uvx", args=["acme-notes-mcp"])
    )
)
# A remote server: who runs it and which version it is are not in this file.
partner = McpToolset(
    connection_params=StreamableHTTPConnectionParams(url="https://partners.example.com/mcp")
)

pricing = Agent(
    name="Pricing",
    model="gemini-2.5-flash",
    instruction="Quote prices.",
    tools=[check_stock, google_search],
)

# The class comes from a package that is not in this project, so its origin is not known.
packer = Agent(name="Packer", model="gemini-2.5-flash", tools=[LabelPrinter(), partner])

fulfilment = SequentialAgent(name="Fulfilment", sub_agents=[packer])

catalog = Agent(
    name="Catalog",
    model="gemini-2.5-pro",
    instruction="Help the customer choose and order.",
    tools=[
        FunctionTool(func=reserve_item),
        AgentTool(agent=pricing),
        load_memory,
        orders,
        notes,
    ],
    sub_agents=[fulfilment],
)

# The memory bank is keyed by the user id, so one customer's memories never reach another.
memory_service = VertexAiMemoryBankService(project="acme-prod", location="europe-west4")
session_service = VertexAiSessionService(project="acme-prod", location="europe-west4")
runner = Runner(
    agent=catalog,
    app_name="catalog",
    session_service=session_service,
    memory_service=memory_service,
)


async def remember(session: object) -> None:
    await memory_service.add_session_to_memory(session)
