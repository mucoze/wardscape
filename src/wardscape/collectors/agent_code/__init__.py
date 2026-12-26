"""Read agents, tools, delegation and memory from the source of agent frameworks.

The specification is docs/specs/agent-framework-readers.md. The source is parsed and never imported
or run.
"""

import ast

from wardscape.collectors.agent_code.adk import AdkReader
from wardscape.collectors.agent_code.agent_framework import AgentFrameworkReader
from wardscape.collectors.agent_code.base import Resolver, SourceReader
from wardscape.collectors.agent_code.claude_sdk import ClaudeSDKReader
from wardscape.collectors.agent_code.crewai import CrewAIReader
from wardscape.collectors.agent_code.facts import (
    AgentFact,
    Exported,
    Facts,
    KnowledgeFact,
    MemoryFact,
    ServerFact,
    ToolFact,
)
from wardscape.collectors.agent_code.frameworks import unread_frameworks
from wardscape.collectors.agent_code.langgraph import LangGraphReader
from wardscape.collectors.agent_code.llama_index import LlamaIndexReader
from wardscape.collectors.agent_code.openai_agents import OpenAIAgentsReader
from wardscape.collectors.agent_code.pydantic_ai import PydanticAIReader
from wardscape.collectors.agent_code.semantic_kernel import SemanticKernelReader
from wardscape.collectors.agent_code.smolagents import SmolagentsReader
from wardscape.collectors.agent_code.strands import StrandsReader
from wardscape.collectors.base import CollectionError

__all__ = [
    "AgentFact",
    "Exported",
    "Facts",
    "KnowledgeFact",
    "MemoryFact",
    "Resolver",
    "ServerFact",
    "ToolFact",
    "read_source",
]

_READERS: tuple[type[SourceReader], ...] = (
    OpenAIAgentsReader,
    CrewAIReader,
    StrandsReader,
    LangGraphReader,
    ClaudeSDKReader,
    AdkReader,
    PydanticAIReader,
    AgentFrameworkReader,
    SmolagentsReader,
    LlamaIndexReader,
    SemanticKernelReader,
)


def read_source(content: bytes, file: str = "", resolve: Resolver | None = None) -> Facts | None:
    """The facts of one Python file, or None if it uses no known framework.

    `resolve` gives what another file of the same run binds to an imported name.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        raise CollectionError("the file is not valid Python source") from error
    facts = Facts(unread=unread_frameworks(tree))
    used = False
    for reader_class in _READERS:
        reader = reader_class(tree, file, resolve)
        if reader.uses_framework:
            used = True
            facts.absorb(reader.read())
    return facts if used or facts.unread else None
