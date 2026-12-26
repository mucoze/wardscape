"""Types used to define rules."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict

from wardscape.graph.builder import SecurityGraph
from wardscape.model.finding import Fix, PathStep, Severity, Status
from wardscape.model.nodes import Approval, ExternalInput, Tool, ToolOrigin


class RuleMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    title: str
    severity: Severity
    description: str
    remediation: str


@dataclass(frozen=True)
class Outcome:
    """What a rule concluded. The registry turns it into a finding."""

    status: Status
    resource_id: str
    message: str
    path: tuple[PathStep, ...] = ()
    # Only used for failures.
    fixes: tuple[Fix, ...] = ()


type Evaluate = Callable[[SecurityGraph], Iterable[Outcome]]


@dataclass(frozen=True)
class Rule:
    metadata: RuleMetadata
    evaluate: Evaluate
    references: tuple[str, ...]
    # Set only for rules that a person wrote in a file (ADR 0015).
    source: Literal["custom"] | None = None


_NOT_A_PERSON = {
    Approval.NONE: "nothing stops a call",
    Approval.MODEL: "a model reviews calls, but no person approves them",
    Approval.SOME_CALLS: "only some calls reach a person",
}


def explain_approval(approval: Approval | None) -> tuple[Status, str]:
    """Turn who approves a call into a status and a clause that names the value.

    Only a person who decides every call resolves a finding that approval can resolve.
    """
    if approval is Approval.HUMAN:
        return Status.PASS, "a person approves each call"
    if approval is None:
        return Status.UNKNOWN, "it is not known who approves calls"
    return Status.FAIL, _NOT_A_PERSON[approval]


_TOOL_ORIGIN = {
    ToolOrigin.THIRD_PARTY: "a third-party tool",
    ToolOrigin.USERS: "a tool that users write",
    None: "a tool of unknown origin",
}


def describe_source(source: ExternalInput | Tool) -> str:
    """Name the source of a path, saying what kind of tool it is if it is one."""
    if isinstance(source, ExternalInput):
        return f"'{source.name}'"
    return f"'{source.name}' ({_TOOL_ORIGIN.get(source.origin, 'a tool')})"


def unknown_trust(source: ExternalInput | Tool) -> str:
    """Name what is missing when the trust of a source is not known."""
    if isinstance(source, ExternalInput):
        return "the trust level of the input"
    return "who controls the tool"
