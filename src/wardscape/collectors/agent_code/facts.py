"""What the readers state about the agents of one Python file."""

from dataclasses import dataclass, field

from wardscape.model.nodes import (
    FileAccess,
    McpTransport,
    MemoryScope,
    NetworkAccess,
    ToolEffect,
    ToolOrigin,
)


@dataclass(eq=False)
class ToolFact:
    name: str
    origin: ToolOrigin | None
    # Tools of one project share a node when they have the same key.
    key: str
    # The file that defines the tool; code of the project is told apart by file.
    file: str = ""
    # Set where the source states that the tool runs code written by the model, and what bounds it.
    effect: ToolEffect | None = None
    file_access: FileAccess | None = None
    network_access: NetworkAccess | None = None


@dataclass(eq=False)
class KnowledgeFact:
    """An index or store that a tool of an agent retrieves from. One fact is one source."""

    name: str
    line: int


@dataclass(eq=False)
class ServerFact:
    name: str
    transport: McpTransport | None
    version_pinned: bool | None
    line: int
    # Whether the server is given a `tool_filter`, so the agent may see only some of its tools.
    filtered: bool = False
    # Who controls the server, where the code states it: an in-process server is the application's.
    origin: ToolOrigin | None = None
    # The tools that the source gives an in-process server, or None where the source does not state
    # them.
    provides: list[ToolFact] | None = None


@dataclass(eq=False)
class AgentFact:
    name: str
    line: int
    framework: str
    # The name that the code gives the agent, as the other agents of a framework address it.
    declared_name: str | None = None
    tools: list[ToolFact] = field(default_factory=list[ToolFact])
    servers: list[ServerFact] = field(default_factory=list[ServerFact])
    delegates: list["AgentFact"] = field(default_factory=list["AgentFact"])
    # The agents this one hands the run to. Unlike `delegates`, it leaves out agents used as tools,
    # which run on their own and do not share the session of the run.
    handoffs: list["AgentFact"] = field(default_factory=list["AgentFact"])
    # Fields of the agent that the reader could not state, such as "tools" or "delegates_to".
    gaps: set[str] = field(default_factory=set[str])
    allows_delegation: bool | None = False
    # Whether the agent belongs to a crew whose members and process were all read.
    in_known_crew: bool = False
    # Whether the reader could state the memory of the agent, including that it has none.
    memory_known: bool = False
    # Whether a run with a session reaches the agent.
    session_linked: bool = False
    # Whether a run of the agent sets a session, conversation or response chain that is not read.
    unclear_run: bool = False
    # Names of MCP servers that the agent uses and that this file does not define; the run resolves
    # them against the servers of other files.
    server_names: set[str] = field(default_factory=set[str])
    # The knowledge sources that the agent retrieves from, and whether the reader states them. A
    # reader that does not leaves the agent's `knowledge` gap; one that does sets `knowledge_known`
    # and adds "knowledge" to `gaps` for a retrieval tool whose source it could not follow.
    knowledge: list[KnowledgeFact] = field(default_factory=list[KnowledgeFact])
    knowledge_known: bool = False
    # Whether the agent has a tool that reads a memory service of the run, such as `load_memory`.
    loads_memory: bool = False
    # Whether the memory that the agent reads or writes is not fully read, such as a memory service
    # that is not understood or one that nothing is shown to write.
    reads_unread: bool = False
    writes_unread: bool = False


@dataclass(eq=False)
class MemoryFact:
    name: str
    agents: list[AgentFact]
    scope: MemoryScope | None = MemoryScope.SHARED
    retention_limited: bool | None = None
    # Why the scope is unknown when `scope` is None; the generic reason applies when this is empty.
    scope_gap: str = ""
    # The agents that write the memory when they are not the same as those that read it.
    writers: list[AgentFact] | None = None


Exported = AgentFact | ServerFact | ToolFact | MemoryFact


@dataclass
class Facts:
    agents: list[AgentFact] = field(default_factory=list[AgentFact])
    servers: list[ServerFact] = field(default_factory=list[ServerFact])
    memories: list[MemoryFact] = field(default_factory=list[MemoryFact])
    # The frameworks with a run or a compiled graph that sets memory and whose agent is not read, so
    # that any agent of that framework may be the one that it gives memory.
    unknown_runs: set[str] = field(default_factory=set[str])
    # Known frameworks that the file imports and no reader covers.
    unread: list[str] = field(default_factory=list[str])
    # What a reader met in the file and could not read, such as a graph that is built by hand.
    notes: list[str] = field(default_factory=list[str])
    # Module-level names that other files of the run can import.
    exports: dict[str, Exported] = field(default_factory=dict[str, Exported])

    def absorb(self, other: "Facts") -> None:
        self.agents += other.agents
        self.servers += other.servers
        self.memories += other.memories
        self.exports.update(other.exports)
        self.unknown_runs |= other.unknown_runs
        self.notes += [note for note in other.notes if note not in self.notes]
