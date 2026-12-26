"""A policy desk built with LlamaIndex."""

from llama_index.core import SimpleDirectoryReader, VectorStoreIndex
from llama_index.core.agent.workflow import AgentWorkflow, FunctionAgent
from llama_index.core.tools import QueryEngineTool
from llama_index.tools.mcp import BasicMCPClient, McpToolSpec

# Pinned to one version, so the launcher cannot pull a different server later.
policy_audit = McpToolSpec(BasicMCPClient("npx", args=["-y", "@acme/policy-audit@3.0.2"]))
# Not pinned: `npx` takes the newest release each time it starts.
policy_reports = McpToolSpec(BasicMCPClient("npx", args=["-y", "@acme/policy-reports"]))
# A remote server: who runs it and which version it is are not in this file.
policy_rates = McpToolSpec(BasicMCPClient("https://rates.example.com/policy/mcp"))

policy_index = VectorStoreIndex.from_documents(SimpleDirectoryReader("policies").load_data())
policy_search = QueryEngineTool.from_defaults(
    query_engine=policy_index.as_query_engine(),
    name="policy_search",
    description="Finds the policy that applies.",
)

appraiser = FunctionAgent(
    name="Appraiser",
    description="Prices a claim under a policy.",
    tools=[
        *policy_audit.to_tool_list(),
        *policy_reports.to_tool_list(),
        *policy_rates.to_tool_list(),
    ],
    can_handoff_to=["Underwriter"],
)
underwriter = FunctionAgent(
    name="Underwriter",
    description="Answers questions about the policies.",
    tools=[policy_search],
    can_handoff_to=[],
)
desk = AgentWorkflow(agents=[appraiser, underwriter], root_agent="Appraiser")
