"""Read CrewAI agents and the crews that give them delegation and memory."""

import ast

from wardscape.collectors.agent_code.base import DELEGATES, SourceReader
from wardscape.collectors.agent_code.facts import AgentFact, MemoryFact


class CrewAIReader(SourceReader):
    framework = "crewai"
    roots = frozenset({"crewai"})
    label_argument = "role"

    def configure_agent(self, arguments: dict[str, ast.expr], agent: AgentFact) -> None:
        delegation = arguments.get("allow_delegation")
        if delegation is not None:
            agent.allows_delegation = (
                delegation.value
                if isinstance(delegation, ast.Constant) and isinstance(delegation.value, bool)
                else None
            )

    def read_framework(self, calls: list[ast.Call]) -> None:
        for call in calls:
            if self._callee(call.func) == "Crew":
                self._crew(call)
        for agent in self.facts.agents:
            unproven = agent.allows_delegation is None or not agent.in_known_crew
            if agent.allows_delegation is not False and unproven:
                agent.gaps.add(DELEGATES)

    def _crew(self, call: ast.Call) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        listed = self.list_of(arguments["agents"]) if "agents" in arguments else None
        members: list[AgentFact] = []
        complete = listed is not None and not call.args
        for element in listed or []:
            member = self.agent_of(element)
            if member is None:
                complete = False
            else:
                members.append(member)
        process = arguments.get("process")
        sequential = process is None or (
            isinstance(process, ast.Attribute) and process.attr == "sequential"
        )
        if not sequential or "manager_agent" in arguments or "manager_llm" in arguments:
            complete = False
        memory = arguments.get("memory")
        has_memory = isinstance(memory, ast.Constant) and memory.value is True
        memory_known = memory is None or (
            isinstance(memory, ast.Constant) and isinstance(memory.value, bool)
        )
        for member in members:
            member.memory_known = memory_known
            if not complete:
                member.gaps.add(DELEGATES)
                continue
            member.in_known_crew = True
            if member.allows_delegation:
                for other in members:
                    if other is not member and other not in member.delegates:
                        member.delegates.append(other)
        if has_memory:
            name = self._binding(call) or f"crew-{call.lineno}"
            self.facts.memories.append(MemoryFact(name, members))
