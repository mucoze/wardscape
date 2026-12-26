"""The file format of custom rules (docs/specs/policy-and-custom-rules.md, ADR 0015).

A rule is data: a node kind and a condition tree over snapshot attributes. Nothing in it runs.
"""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Scalar = str | bool

RuleId = Annotated[str, StringConstraints(pattern=r"^custom\.[a-z][a-z0-9_]{0,56}$")]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
LongText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
Message = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]

MAX_RULES = 200
MAX_DEPTH = 5
MAX_TESTS = 20
MAX_VALUES = 20

# Kinds that a rule may judge. The names are those of the snapshot schema.
NodeKind = Literal[
    "agent",
    "model_deployment",
    "tool",
    "mcp_server",
    "agent_memory",
    "knowledge_source",
    "data_store",
    "external_destination",
    "external_input",
]


class Condition(BaseModel):
    """Exactly one of ``all``, ``any``, ``not`` or a test (``attribute`` with one operator)."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    all_: tuple["Condition", ...] | None = Field(default=None, alias="all", min_length=1)
    any_: tuple["Condition", ...] | None = Field(default=None, alias="any", min_length=1)
    not_: "Condition | None" = Field(default=None, alias="not")
    attribute: str | None = Field(default=None, min_length=1, max_length=64)
    is_: Scalar | None = Field(default=None, alias="is")
    is_not: Scalar | None = None
    in_: tuple[Scalar, ...] | None = Field(
        default=None, alias="in", min_length=1, max_length=MAX_VALUES
    )
    not_in: tuple[Scalar, ...] | None = Field(default=None, min_length=1, max_length=MAX_VALUES)

    @model_validator(mode="after")
    def exactly_one_form(self) -> Self:
        operators = [
            self.is_ is not None,
            self.is_not is not None,
            self.in_ is not None,
            self.not_in is not None,
        ]
        combinators = [self.all_ is not None, self.any_ is not None, self.not_ is not None]
        if self.attribute is None:
            if sum(combinators) != 1 or any(operators):
                raise ValueError("write exactly one of all, any, not or a test")
        elif any(combinators) or sum(operators) != 1:
            raise ValueError("a test has an attribute and exactly one of is, is_not, in, not_in")
        return self


class CustomRule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: RuleId
    title: Title
    severity: Literal["low", "medium", "high", "critical"]
    description: LongText
    remediation: LongText
    applies_to: NodeKind
    filter: Condition | None = None
    fail_when: Condition
    message: Message | None = None


class CustomRuleFile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    rules: tuple[CustomRule, ...] = Field(max_length=MAX_RULES)
