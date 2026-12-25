"""The agent frameworks that wardscape knows by their imports, and which of them it reads."""

import ast

# Import paths of the frameworks that have no reader yet. A file that imports one is a gap, so that
# a project built with it does not scan clean. A reader that is added removes its framework here.
UNREAD = {
    "langgraph": ("langgraph",),
    "langchain": ("langchain",),
    "google.adk": ("google.adk",),
    "strands": ("strands",),
    "pydantic_ai": ("pydantic_ai",),
    "claude_agent_sdk": ("claude_agent_sdk",),
    "llama_index": ("llama_index",),
    "agent_framework": ("agent_framework",),
    "smolagents": ("smolagents",),
    "autogen_agentchat": ("autogen_agentchat",),
    "semantic_kernel": ("semantic_kernel",),
}


def unread_frameworks(tree: ast.Module) -> list[str]:
    """The known frameworks without a reader that a file imports, in a fixed order."""
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            modules.add(node.module)
            # `from google import adk` names a submodule that way.
            modules.update(f"{node.module}.{alias.name}" for alias in node.names)
    return [
        name
        for name, paths in UNREAD.items()
        if any(
            module == path or module.startswith(f"{path}.") for module in modules for path in paths
        )
    ]
