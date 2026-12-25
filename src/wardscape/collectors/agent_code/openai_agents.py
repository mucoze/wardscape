"""Read OpenAI Agents SDK agents, and the sessions that give their runs memory.

A session belongs to a run, not to an agent: `Runner.run(agent, input, session=s)` makes the
starting agent and every agent it hands off to read and write `s`.
"""

import ast
from dataclasses import dataclass

from wardscape.collectors.agent_code.base import SourceReader, literal
from wardscape.collectors.agent_code.facts import AgentFact, MemoryFact
from wardscape.model.nodes import MemoryScope

_RUN_METHODS = frozenset({"run", "run_sync", "run_streamed"})
# Arguments of a run that continue a conversation kept by the service, which is not read as memory.
_CHAINS = ("conversation_id", "previous_response_id")
_MAX_WRAPPING = 4


@dataclass(frozen=True)
class _Session:
    # The argument that holds the session id and its position when it can be positional.
    id_name: str
    id_index: int | None
    # sqlite: db_path decides; sql: a URL or engine decides; stored: always a store outside the
    # process; wrapper: the session it wraps decides.
    backend: str


_SESSIONS = {
    "SQLiteSession": _Session("session_id", 0, "sqlite"),
    "AsyncSQLiteSession": _Session("session_id", 0, "sqlite"),
    "AdvancedSQLiteSession": _Session("session_id", 0, "sqlite"),
    "SQLAlchemySession": _Session("session_id", 0, "sql"),
    "RedisSession": _Session("session_id", 0, "stored"),
    "MongoDBSession": _Session("session_id", 0, "stored"),
    "DaprSession": _Session("session_id", 0, "stored"),
    "OpenAIConversationsSession": _Session("conversation_id", None, "stored"),
    "OpenAIResponsesCompactionSession": _Session("session_id", None, "wrapper"),
    "EncryptedSession": _Session("session_id", 0, "wrapper"),
}


class OpenAIAgentsReader(SourceReader):
    framework = "openai"
    roots = frozenset({"agents"})
    label_argument = "name"

    def read_framework(self, calls: list[ast.Call]) -> None:
        in_function = _calls_in_functions(self.tree)
        self.sessions: dict[int, MemoryFact] = {}
        for call in calls:
            kind = self._session_class(call.func)
            if kind is not None:
                self._session(kind, call, id(call) in in_function)
        for call in calls:
            self._run(call)

    def call_fact(self, call: ast.Call) -> MemoryFact | None:
        return self.sessions.get(id(call))

    # Sessions

    def _session_class(self, func: ast.expr) -> str | None:
        """The class of a session that a call constructs, directly or by a `from_*` method."""
        name = self._callee(func)
        if name in _SESSIONS:
            return name
        if isinstance(func, ast.Attribute) and func.attr.startswith("from_"):
            owner = self._callee(func.value)
            if owner in _SESSIONS:
                return owner
        return None

    def _session(self, kind: str, call: ast.Call, inside: bool) -> None:
        name = self._binding(call) or f"{kind}-{call.lineno}"
        fact = MemoryFact(name, [], self._scope(kind, call, inside), self._retention(kind, call))
        self.sessions[id(call)] = fact
        self.facts.memories.append(fact)

    def _argument(self, call: ast.Call, name: str, index: int | None = None) -> ast.expr | None:
        for item in call.keywords:
            if item.arg == name:
                return item.value
        if index is not None and not any(isinstance(arg, ast.Starred) for arg in call.args):
            return call.args[index] if index < len(call.args) else None
        return None

    def _text_of(self, node: ast.expr | None) -> str | None:
        """A string that the source writes out. It is read to decide, never kept."""
        value = literal(self.deref(node)) if node is not None else None
        return value if isinstance(value, str) else None

    def _underlying(self, kind: str, call: ast.Call) -> tuple[str, ast.Call] | None:
        index = 1 if kind == "EncryptedSession" else None
        node = self._argument(call, "underlying_session", index)
        if node is None:
            return None
        node = self.deref(node)
        if isinstance(node, ast.Call):
            inner = self._session_class(node.func)
            if inner is not None:
                return inner, node
        return None

    def _backend(self, kind: str, call: ast.Call, depth: int = 0) -> str:
        """Where the session keeps its messages: memory, stored or unknown."""
        match _SESSIONS[kind].backend:
            case "stored":
                return "stored"
            case "sqlite":
                node = self._argument(call, "db_path", 1)
                if node is None:
                    return "memory"
                path = self._text_of(node)
                if path is None:
                    return "unknown"
                return "memory" if ":memory:" in path or not path else "stored"
            case "sql":
                url = self._argument(call, "url")
                if url is None:
                    engine = self._argument(call, "engine")
                    engine = self.deref(engine) if engine is not None else None
                    url = engine.args[0] if isinstance(engine, ast.Call) and engine.args else None
                text = self._text_of(url)
                return "unknown" if text is None else _url_backend(text)
            case _:
                inner = self._underlying(kind, call)
                if inner is None or depth >= _MAX_WRAPPING:
                    return "unknown"
                return self._backend(inner[0], inner[1], depth + 1)

    def _has_literal_id(self, kind: str, call: ast.Call, depth: int = 0) -> bool:
        spec = _SESSIONS[kind]
        text = self._text_of(self._argument(call, spec.id_name, spec.id_index))
        if text:
            return True
        if spec.backend == "wrapper" and depth < _MAX_WRAPPING:
            inner = self._underlying(kind, call)
            return inner is not None and self._has_literal_id(inner[0], inner[1], depth + 1)
        return False

    def _scope(self, kind: str, call: ast.Call, inside: bool) -> MemoryScope | None:
        """Whose runs share the session, where the source proves it."""
        backend = self._backend(kind, call)
        if backend == "memory":
            return MemoryScope.SESSION if inside else MemoryScope.SHARED
        literal_id = self._has_literal_id(kind, call)
        if literal_id and (backend == "stored" or (backend == "unknown" and not inside)):
            return MemoryScope.SHARED
        return None

    def _retention(self, kind: str, call: ast.Call, depth: int = 0) -> bool | None:
        if kind == "EncryptedSession":
            return True
        ttl = literal(self.deref(node)) if (node := self._argument(call, "ttl")) else None
        if isinstance(ttl, int | float) and not isinstance(ttl, bool) and ttl > 0:
            return True
        if _SESSIONS[kind].backend == "wrapper" and depth < _MAX_WRAPPING:
            inner = self._underlying(kind, call)
            if inner is not None:
                return self._retention(inner[0], inner[1], depth + 1)
        return None

    # Runs

    def _run(self, call: ast.Call) -> None:
        func = call.func
        if not isinstance(func, ast.Attribute):
            return
        start: AgentFact | None
        if func.attr in _RUN_METHODS and self._callee(func.value) == "Runner":
            node = call.args[0] if call.args else self._argument(call, "starting_agent")
            start = self.agent_of(node) if node is not None else None
            unread = any(isinstance(arg, ast.Starred) for arg in call.args[1:])
        elif func.attr == "as_tool":
            start = self.agent_of(func.value)
            unread = False
        else:
            return
        keywords = {item.arg: item.value for item in call.keywords if item.arg}
        unread = unread or any(item.arg is None for item in call.keywords)
        memory: MemoryFact | None = None
        session = keywords.get("session")
        if session is not None and not _is_none(session):
            memory = self._session_of(session)
            unread = unread or memory is None
        unread = unread or any(
            name in keywords and not _is_none(keywords[name]) for name in _CHAINS
        )
        if start is None:
            # Any agent of the project could be the one that this run gives a session or a chain.
            if memory is not None or unread:
                self.facts.unknown_run = True
            return
        for agent in _reach(start):
            if memory is not None:
                agent.session_linked = True
                if agent not in memory.agents:
                    memory.agents.append(agent)
            if unread:
                agent.unclear_run = True

    def _session_of(self, node: ast.expr) -> MemoryFact | None:
        node = self.deref(node)
        if isinstance(node, ast.Name):
            found = self.imported_fact(node.id)
            return found if isinstance(found, MemoryFact) else None
        return self.sessions.get(id(node)) if isinstance(node, ast.Call) else None


def _reach(start: AgentFact | None) -> list[AgentFact]:
    """The agent that starts a run and every agent that it reaches by handoffs."""
    reached: list[AgentFact] = []
    pending = [start] if start is not None else []
    while pending:
        agent = pending.pop()
        if agent not in reached:
            reached.append(agent)
            pending.extend(agent.handoffs)
    return reached


def _is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _url_backend(url: str) -> str:
    """Whether the URL of a database names one that lives and dies with the process."""
    scheme, separator, rest = url.partition("://")
    if not separator:
        return "unknown"
    if scheme.split("+")[0] == "sqlite":
        return "memory" if rest.strip("/") in {"", ":memory:"} else "stored"
    return "stored"


def _calls_in_functions(tree: ast.Module) -> set[int]:
    """The calls that run inside a function, where a value lives only as long as one call."""
    inside: set[int] = set()
    pending: list[tuple[ast.AST, bool]] = [(tree, False)]
    while pending:
        node, in_function = pending.pop()
        if in_function and isinstance(node, ast.Call):
            inside.add(id(node))
        nested = in_function or isinstance(
            node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
        )
        pending.extend((child, nested) for child in ast.iter_child_nodes(node))
    return inside
