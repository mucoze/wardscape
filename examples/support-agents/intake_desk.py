"""An intake desk built with Semantic Kernel."""

from semantic_kernel.agents import ChatCompletionAgent, HandoffOrchestration, OrchestrationHandoffs
from semantic_kernel.connectors.mcp import MCPSsePlugin, MCPStdioPlugin
from semantic_kernel.functions import kernel_function

# Pinned to one version, so the launcher cannot pull a different server later.
intake_audit = MCPStdioPlugin(
    name="intake_audit", command="npx", args=["-y", "@acme/intake-audit@1.4.0"]
)
# Not pinned: `npx` takes the newest release each time it starts.
intake_reports = MCPStdioPlugin(
    name="intake_reports", command="npx", args=["-y", "@acme/intake-reports"]
)
# A remote server: who runs it and which version it is are not in this file.
intake_rates = MCPSsePlugin(name="intake_rates", url="https://rates.example.com/intake/sse")


class FormsPlugin:
    @kernel_function(description="Files one intake form.")
    def file_form(self, applicant: str) -> str:
        return applicant


receptionist = ChatCompletionAgent(
    name="Receptionist",
    description="Takes in a new case.",
    plugins=[FormsPlugin(), intake_audit, intake_reports, intake_rates],
)
reviewer = ChatCompletionAgent(
    name="Reviewer",
    description="Reviews a filed case.",
)
handoffs = OrchestrationHandoffs().add(receptionist, reviewer, "Pass a filed case on.")
desk = HandoffOrchestration(members=[receptionist, reviewer], handoffs=handoffs)
