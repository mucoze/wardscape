"""What the readers state about the agents of one Python file."""

from dataclasses import dataclass, field

from wardscape.model.nodes import McpTransport, MemoryScope, ToolOrigin


@dataclass(eq=False)
class ToolFact:
    name: str
    origin: ToolOrigin | None
    # Tools of one project share a node when they have the same key.
    key: str
    # The file that defines the tool; code of the project is told apart by file.
    file: str = ""


@dataclass(eq=False)
class ServerFact:
    name: str
    transport: McpTransport | None
    version_pinned: bool | None
    line: int
    # Whether the server is given a `tool_filter`, so the agent may see only some of its tools.
    filtered: bool = False


@dataclass(eq=False)
class AgentFact:
    name: str
    line: int
    framework: str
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


@dataclass(eq=False)
class MemoryFact:
    name: str
    agents: list[AgentFact]
    scope: MemoryScope | None = MemoryScope.SHARED
    retention_limited: bool | None = None


Exported = AgentFact | ServerFact | ToolFact | MemoryFact


@dataclass
class Facts:
    agents: list[AgentFact] = field(default_factory=list[AgentFact])
    servers: list[ServerFact] = field(default_factory=list[ServerFact])
    memories: list[MemoryFact] = field(default_factory=list[MemoryFact])
    # Whether a run that sets a session, a chain or unpacked arguments has a starting agent that is
    # not read, so that any agent of the project may be the one that it gives memory.
    unknown_run: bool = False
    # Known frameworks that the file imports and no reader covers.
    unread: list[str] = field(default_factory=list[str])
    # Module-level names that other files of the run can import.
    exports: dict[str, Exported] = field(default_factory=dict[str, Exported])

    def absorb(self, other: "Facts") -> None:
        self.agents += other.agents
        self.servers += other.servers
        self.memories += other.memories
        self.exports.update(other.exports)
        self.unknown_run = self.unknown_run or other.unknown_run
