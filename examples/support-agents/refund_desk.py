"""A fictional refund desk built with LangChain and LangGraph."""

from langchain.agents import create_agent
from langchain_core.tools import tool
from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import StateGraph
from langgraph.prebuilt import create_react_agent
from langgraph.store.memory import InMemoryStore
from langgraph_supervisor import create_supervisor
from langgraph_swarm import create_handoff_tool, create_swarm

MODEL = "openai:gpt-5"


@tool
def look_up_order(order_id: str) -> str:
    """Read an order."""
    return order_id


@tool
def refund_order(order_id: str, amount: float) -> str:
    """Refund an order."""
    return order_id


# A pinned local server, an unpinned one and a remote one.
mcp = MultiServerMCPClient(
    {
        "ledger": {
            "transport": "stdio",
            "command": "npx",
            "args": ["-y", "@acme/ledger-mcp@1.2.0"],
        },
        "carrier": {
            "transport": "stdio",
            "command": "npx",
            "args": ["-y", "@acme/carrier-mcp"],
        },
        "policy": {"transport": "streamable_http", "url": "https://policy.example.com/mcp"},
    }
)

orders = create_agent(MODEL, tools=[look_up_order, {"type": "web_search_preview"}], name="orders")
payments = create_react_agent(MODEL, tools=[refund_order], name="payments")

# The supervisor delegates to both agents, and one thread history is kept for the three of them.
desk = create_supervisor([orders, payments], model=MODEL, supervisor_name="desk")
checkpointer = InMemorySaver()
desk_app = desk.compile(checkpointer=checkpointer)


async def build_tracker():
    # The tools come from a server at run time, so the agent's tools are not known from the code.
    tools = await mcp.get_tools()
    return create_agent(MODEL, tools, name="tracker")


# A swarm: the intake agent can hand a conversation over to the escalation agent.
intake = create_agent(MODEL, tools=[create_handoff_tool(agent_name="escalation")], name="intake")
escalation = create_agent(MODEL, tools=[refund_order], name="escalation")
swarm = create_swarm([intake, escalation], default_active_agent="intake")
store = InMemoryStore()
swarm_app = swarm.compile(store=store)

# A hand-built graph: what its nodes call is not read.
auditor = create_agent(MODEL, tools=[look_up_order], name="auditor")
audit = StateGraph(dict)
audit.add_node("audit", auditor)
