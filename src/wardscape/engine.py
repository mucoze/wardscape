"""Analyze a snapshot. Has no knowledge of files, networks or cloud providers."""

from pydantic import AwareDatetime, BaseModel, ConfigDict

from wardscape import __version__
from wardscape.break_points import BreakPoint, rank_break_points
from wardscape.checks.base import Rule
from wardscape.checks.registry import load_rules, run_rules
from wardscape.external import attach
from wardscape.graph.builder import build_graph
from wardscape.graph.paths import agents_without_memory_verdict, agents_without_path_verdict
from wardscape.model.acceptance import Acceptance
from wardscape.model.evidence import AttackTest, Evidence, EvidenceState, application_digest
from wardscape.model.external import ExternalFinding, ExternalResult
from wardscape.model.finding import Finding, Severity, Status
from wardscape.model.history import RunHistory
from wardscape.model.policy import RefusedAcceptance
from wardscape.model.snapshot import CollectionGap, Snapshot

REPORT_VERSION = "0.5"


class Report(BaseModel):
    # The output always contains every field, so the schema requires them (report_version first).
    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)

    report_version: str = REPORT_VERSION
    tool_version: str
    snapshot_source: str
    snapshot_collected_at: AwareDatetime
    resource_count: int
    gaps: tuple[CollectionGap, ...]
    findings: tuple[Finding, ...]
    break_points: tuple[BreakPoint, ...]
    # Agents that untrusted_input_to_business_write and untrusted_input_to_external_channel could
    # not judge because a gap hides their inputs, tools or what their tools write or send.
    path_unjudged_agents: tuple[str, ...] = ()
    # Agents whose memory memory_poisoned_by_untrusted_input and memory_without_tenant_isolation
    # could not judge because a gap hides the memory they read or write.
    memory_unjudged_agents: tuple[str, ...] = ()
    evidence_issues: tuple[str, ...] = ()
    # Results of other tools on resources of the snapshot. They never change a finding (ADR 0007).
    external_findings: tuple[ExternalFinding, ...] = ()
    external_read: int = 0
    external_unmatched: int = 0
    # Accepted risks (ADR 0009). The findings carry their own acceptance.
    acceptances_read: int = 0
    unmatched_acceptances: tuple[Acceptance, ...] = ()
    expired_acceptances: tuple[Acceptance, ...] = ()
    # Set by --policy (ADR 0015): failures whose acceptance it refused, so they count again.
    policy_read: bool = False
    refused_acceptances: tuple[RefusedAcceptance, ...] = ()
    # How many rules came from --rules files (ADR 0015).
    custom_rules_read: int = 0
    # Set by scan --history. Context only: never changes a finding, fingerprint or exit code.
    history: RunHistory | None = None

    @property
    def gap_notices(self) -> tuple[tuple[str, str], ...]:
        """A heading and a note for each group of rules that gaps kept from judging some agents.

        Every report format shows them near the top, since these rules give no result, not even
        unknown, for what a gap hides.
        """
        notices: list[tuple[str, str]] = []
        if self.path_unjudged_agents:
            notices.append(
                (
                    "Attack paths not fully judged.",
                    "The attack-path rules (untrusted_input_to_business_write, "
                    "untrusted_input_to_external_channel) could not judge "
                    f"{_agents(self.path_unjudged_agents)} because collection gaps leave inputs, "
                    "tools, or what tools write or send unknown. No route was judged for them, so "
                    "a missing result from these rules is not a clean result. The collection gaps "
                    "and --fail-on-unknown show the rest.",
                )
            )
        if self.memory_unjudged_agents:
            notices.append(
                (
                    "Memory not fully judged.",
                    "The memory rules (memory_poisoned_by_untrusted_input, "
                    "memory_without_tenant_isolation) could not judge the memory of "
                    f"{_agents(self.memory_unjudged_agents)} because collection gaps leave the "
                    "memory they read or write unknown. Memory that these gaps hide was not "
                    "judged, so a missing result from these rules is not a clean result. The "
                    "collection gaps and --fail-on-unknown show the rest.",
                )
            )
        return tuple(notices)

    def with_status(self, status: Status) -> tuple[Finding, ...]:
        return tuple(item for item in self.findings if item.status is status)

    @property
    def accepted(self) -> tuple[Finding, ...]:
        return tuple(item for item in self.with_status(Status.FAIL) if item.acceptance)

    def fails_at(self, threshold: Severity) -> bool:
        """Accepted failures do not count. Their status and severity are unchanged."""
        return any(
            item.severity.rank >= threshold.rank and item.acceptance is None
            for item in self.with_status(Status.FAIL)
        )

    def related_external(self, finding: Finding) -> tuple[ExternalFinding, ...]:
        """Listed results of other tools on the resource or the path of a finding."""
        nodes = {finding.resource_id, *(step.node_id for step in finding.path)}
        return tuple(
            item for item in self.external_findings if item.is_listed and item.node_id in nodes
        )

    @property
    def is_incomplete(self) -> bool:
        return bool(self.gaps or self.with_status(Status.UNKNOWN))


def analyze(
    snapshot: Snapshot,
    evidence: Evidence | None = None,
    external: tuple[ExternalResult, ...] = (),
    custom_rules: tuple[Rule, ...] = (),
) -> Report:
    graph = build_graph(snapshot)
    findings = run_rules(graph, (*load_rules(), *custom_rules))
    issues: tuple[str, ...] = ()
    if evidence is not None:
        findings, issues = _attach(evidence, findings, application_digest(snapshot))
    attached, unmatched = attach(external, {node.id for node in snapshot.nodes})
    return Report(
        tool_version=__version__,
        snapshot_source=snapshot.source,
        snapshot_collected_at=snapshot.collected_at,
        resource_count=len(snapshot.nodes),
        gaps=snapshot.gaps,
        findings=findings,
        break_points=rank_break_points(findings, graph.nodes),
        path_unjudged_agents=agents_without_path_verdict(graph),
        memory_unjudged_agents=agents_without_memory_verdict(graph),
        evidence_issues=issues,
        external_findings=attached,
        external_read=len(external),
        external_unmatched=unmatched,
        custom_rules_read=len(custom_rules),
    )


def _agents(ids: tuple[str, ...]) -> str:
    return "1 agent" if len(ids) == 1 else f"{len(ids)} agents"


def _attach(
    evidence: Evidence, findings: tuple[Finding, ...], digest: str
) -> tuple[tuple[Finding, ...], tuple[str, ...]]:
    """Add test results to their findings, and explain every result that needs attention."""
    if evidence.application_digest != digest:
        return findings, (
            "The evidence was ignored because the description of the application has changed "
            "since the tests. Run them again.",
        )
    tests: dict[str, list[AttackTest]] = {}
    for test in evidence.tests:
        tests.setdefault(test.fingerprint, []).append(test)
    attached = tuple(
        item.model_copy(update={"evidence": tuple(tests.pop(item.fingerprint, ()))})
        for item in findings
    )
    contradicted = [
        f"An attack succeeded although the rule passes, so a stated control may not work: "
        f"{item.message}"
        for item in attached
        if item.status is Status.PASS
        and any(test.state is EvidenceState.VALIDATED for test in item.evidence)
    ]
    unmatched = [f"No finding matches the tested fingerprint {item}." for item in tests]
    return attached, (*contradicted, *unmatched)
