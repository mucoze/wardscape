"""Command-line interface."""

import hashlib
import json
import re
from collections.abc import Callable
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer

from wardscape import __version__
from wardscape.accept import apply_acceptances
from wardscape.checks.base import Rule
from wardscape.checks.registry import load_rules
from wardscape.collectors.acceptance import load_acceptances
from wardscape.collectors.azure import AzureFoundryCollector
from wardscape.collectors.base import CollectionError, Collector
from wardscape.collectors.bedrock_account import BedrockAccountCollector
from wardscape.collectors.bedrock_accounts import BedrockAccountsCollector
from wardscape.collectors.cloudformation import CloudFormationCollector
from wardscape.collectors.custom_rules import load_custom_rules
from wardscape.collectors.evidence import load_evidence
from wardscape.collectors.fixture import FixtureCollector
from wardscape.collectors.manifest import ManifestCollector
from wardscape.collectors.policy import LoadedPolicy, load_policy
from wardscape.collectors.project import ProjectCollector
from wardscape.collectors.prowler import load_prowler
from wardscape.collectors.supplement import supplement
from wardscape.collectors.vertex import VertexCollector
from wardscape.diff import Diff, compare
from wardscape.engine import Report, analyze
from wardscape.history import apply_history
from wardscape.history_file import read_history, write_history
from wardscape.mcp_client import list_tools
from wardscape.model.acceptance import Acceptance
from wardscape.model.custom_rules import CustomRuleFile
from wardscape.model.finding import Severity
from wardscape.model.history import HistoryFile
from wardscape.model.policy import Policy
from wardscape.model.snapshot import Snapshot
from wardscape.policy import apply_policy, stricter_threshold
from wardscape.reporting.cyclonedx import render_cyclonedx
from wardscape.reporting.html import render_html
from wardscape.reporting.ocsf import render_ocsf
from wardscape.reporting.sarif import render_sarif
from wardscape.reporting.text import render_diff, render_text, sanitize

app = typer.Typer(
    help="Find attack paths from untrusted input to critical systems in AI applications.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
collect_app = typer.Typer(
    help="Build a snapshot from configuration files.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
app.add_typer(collect_app, name="collect")


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    SARIF = "sarif"
    HTML = "html"
    OCSF = "ocsf"


class DiffFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def _today() -> date:
    return date.today()


def _read_acceptances(path: Path | None) -> tuple[Acceptance, ...] | None:
    if path is None:
        return None
    try:
        return load_acceptances(path)
    except CollectionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(2) from error


def _read_rules(paths: list[Path] | None) -> tuple[Rule, ...]:
    try:
        return load_custom_rules(tuple(paths or ()))
    except CollectionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(2) from error


def _read_policy(path: Path | None, rule_files: list[Path] | None) -> LoadedPolicy | None:
    if path is None:
        return None
    try:
        return load_policy(path, tuple(rule_files or ()))
    except CollectionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(2) from error


_POLICY_HELP = (
    "Organization policy (.yaml) that can only make the run stricter: a lower --fail-on, "
    "failures that may not be accepted, a limit on acceptance dates, severity floors and "
    "rule files."
)

_RULES_HELP = (
    "Custom rules (.yaml): data, never code. May be repeated. Their findings are marked custom."
)


def _analyze(
    path: Path,
    evidence: Path | None = None,
    prowler: list[Path] | None = None,
    acceptances: tuple[Acceptance, ...] | None = None,
    custom_rules: tuple[Rule, ...] = (),
    policy: Policy | None = None,
) -> Report:
    return _analyze_snapshot(path, evidence, prowler, acceptances, custom_rules, policy)[1]


def _analyze_snapshot(
    path: Path,
    evidence: Path | None = None,
    prowler: list[Path] | None = None,
    acceptances: tuple[Acceptance, ...] | None = None,
    custom_rules: tuple[Rule, ...] = (),
    policy: Policy | None = None,
) -> tuple[Snapshot, Report]:
    is_manifest = path.suffix.lower() in {".yaml", ".yml"}
    collector = (ManifestCollector if is_manifest else FixtureCollector)(path)
    try:
        external = tuple(result for item in prowler or [] for result in load_prowler(item))
        snapshot = collector.collect()
        report = analyze(
            snapshot, load_evidence(evidence) if evidence else None, external, custom_rules
        )
    except CollectionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(2) from error
    if acceptances is not None:
        report = apply_acceptances(report, acceptances, _today())
    if policy is not None:
        report = apply_policy(report, policy, _today())
    return snapshot, report


def _read_history(path: Path) -> HistoryFile | None:
    try:
        return read_history(path)
    except CollectionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(2) from error


_ACCEPT_HELP = (
    "Accepted risks (.yaml): failures that a named owner keeps until an expiry date. "
    "They stay listed and counted as accepted, and do not count towards --fail-on."
)


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="Manifest (.yaml, .yml) or snapshot (.json).")],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TEXT,
    fail_on: Annotated[
        Severity | None,
        typer.Option(help="Exit with code 1 if a finding has at least this severity."),
    ] = None,
    fail_on_unknown: Annotated[
        bool,
        typer.Option("--fail-on-unknown", help="Exit with code 1 if the analysis is incomplete."),
    ] = False,
    evidence: Annotated[
        Path | None,
        typer.Option(help="Attack test results (.json) to show next to the findings."),
    ] = None,
    prowler: Annotated[
        list[Path] | None,
        typer.Option(
            help="Prowler JSON-OCSF output to show next to the findings. May be repeated."
        ),
    ] = None,
    accept: Annotated[Path | None, typer.Option(help=_ACCEPT_HELP)] = None,
    rules: Annotated[list[Path] | None, typer.Option(help=_RULES_HELP)] = None,
    policy: Annotated[Path | None, typer.Option(help=_POLICY_HELP)] = None,
    history: Annotated[
        Path | None,
        typer.Option(
            help=(
                "History file (.json): label each failure new, returning or unchanged against "
                "the previous run, list what stopped failing, and record this run. Created if "
                "missing. Context only: it never changes a finding or the exit code."
            )
        ),
    ] = None,
    sarif_category: Annotated[
        str | None,
        typer.Option(
            help=(
                "SARIF only: the code scanning category of this run, written as the run's "
                "automation id. Give each file of one upload its own."
            )
        ),
    ] = None,
) -> None:
    """Analyze a manifest or snapshot. Exits with 2 if a file cannot be read or written."""
    earlier = None if history is None else _read_history(history)
    loaded = _read_policy(policy, rules)
    custom_rules = _read_rules(rules) if loaded is None else loaded.rules
    snapshot, report = _analyze_snapshot(
        path,
        evidence,
        prowler,
        _read_acceptances(accept),
        custom_rules,
        None if loaded is None else loaded.policy,
    )
    if history is not None:
        digest = hashlib.sha256(snapshot.model_dump_json().encode()).hexdigest()
        report, recorded = apply_history(report, earlier, digest)
        if recorded is not earlier:
            try:
                write_history(history, recorded)
            except CollectionError as error:
                typer.echo(f"error: {sanitize(str(error))}", err=True)
                raise typer.Exit(2) from error
    match output_format:
        case OutputFormat.TEXT:
            typer.echo(render_text(report))
        case OutputFormat.JSON:
            typer.echo(report.model_dump_json(indent=2, ensure_ascii=True))
        case OutputFormat.SARIF:
            typer.echo(render_sarif(report, (*load_rules(), *custom_rules), path, sarif_category))
        case OutputFormat.HTML:
            typer.echo(render_html(report))
        case OutputFormat.OCSF:
            output = render_ocsf(report)
            if output:
                typer.echo(output)

    if loaded is not None:
        fail_on = stricter_threshold(loaded.policy, fail_on)
        fail_on_unknown = fail_on_unknown or loaded.policy.fail_on_unknown
    failed = fail_on is not None and report.fails_at(fail_on)
    if failed or (fail_on_unknown and report.is_incomplete):
        raise typer.Exit(1)


@app.command()
def bom(
    path: Annotated[Path, typer.Argument(help="Manifest (.yaml, .yml) or snapshot (.json).")],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the document here instead of printing it."),
    ] = None,
) -> None:
    """Write a CycloneDX 1.6 AI bill of materials. Exits with 2 if a file cannot be read."""
    is_manifest = path.suffix.lower() in {".yaml", ".yml"}
    try:
        snapshot = (ManifestCollector if is_manifest else FixtureCollector)(path).collect()
    except CollectionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(2) from error
    content = render_cyclonedx(snapshot)
    if output is None:
        typer.echo(content)
    else:
        output.write_text(f"{content}\n", encoding="utf-8")


@app.command()
def diff(
    before: Annotated[Path, typer.Argument(help="Earlier manifest or snapshot.")],
    after: Annotated[Path, typer.Argument(help="Later manifest or snapshot.")],
    output_format: Annotated[
        DiffFormat, typer.Option("--format", "-f", help="Output format.")
    ] = DiffFormat.TEXT,
    fail_on: Annotated[
        Severity | None,
        typer.Option(help="Exit with code 1 if an introduced finding has at least this severity."),
    ] = None,
    accept: Annotated[Path | None, typer.Option(help=_ACCEPT_HELP)] = None,
    rules: Annotated[list[Path] | None, typer.Option(help=_RULES_HELP)] = None,
    policy: Annotated[Path | None, typer.Option(help=_POLICY_HELP)] = None,
) -> None:
    """Show which failures appeared or disappeared between two files."""
    acceptances = _read_acceptances(accept)
    loaded = _read_policy(policy, rules)
    custom_rules = _read_rules(rules) if loaded is None else loaded.rules
    rules_policy = None if loaded is None else loaded.policy
    changes = compare(
        _analyze(before, acceptances=acceptances, custom_rules=custom_rules, policy=rules_policy),
        _analyze(after, acceptances=acceptances, custom_rules=custom_rules, policy=rules_policy),
    )
    if loaded is not None:
        fail_on = stricter_threshold(loaded.policy, fail_on)
    if output_format is DiffFormat.JSON:
        typer.echo(changes.model_dump_json(indent=2, ensure_ascii=True))
    else:
        typer.echo(render_diff(changes))
    if fail_on is not None and changes.introduces_at(fail_on):
        raise typer.Exit(1)


def _collect(
    make_collector: Callable[[], Collector], manifest: Path | None, output: Path | None
) -> None:
    try:
        snapshot = make_collector().collect()
        if manifest is not None:
            snapshot = supplement(snapshot, ManifestCollector(manifest).collect())
    except CollectionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(2) from error
    content = snapshot.model_dump_json(indent=2, ensure_ascii=True)
    if output is None:
        typer.echo(content)
    else:
        output.write_text(f"{content}\n", encoding="utf-8")


_Output = Annotated[
    Path | None,
    typer.Option("--output", "-o", help="Write the snapshot here instead of printing it."),
]
_Manifest = Annotated[
    Path | None,
    typer.Option(help="Manifest (.yaml) that states what the collector cannot see."),
]


@collect_app.command("cloudformation")
def collect_cloudformation(
    template: Annotated[Path, typer.Argument(help="CloudFormation template (.json, .yaml).")],
    output: _Output = None,
    manifest: _Manifest = None,
) -> None:
    """Read Amazon Bedrock resources from a template. Exits with 2 if a file cannot be read."""
    _collect(lambda: CloudFormationCollector(template), manifest, output)


@collect_app.command("project")
def collect_project(
    paths: Annotated[
        list[Path],
        typer.Argument(
            help="Directories, MCP configuration files (.json) and Python files of agents."
        ),
    ],
    mcp_tools: Annotated[
        Path | None,
        typer.Option(
            help=(
                "Directory of saved tools/list answers, one <server name>.json per server. "
                "Tools are read from these files; no server is started."
            )
        ),
    ] = None,
    output: _Output = None,
    manifest: _Manifest = None,
) -> None:
    """Read MCP servers and agents from framework files. Nothing is run.

    Reads OpenAI Agents SDK, CrewAI, LangChain, LangGraph, Claude Agent SDK, Strands
    Agents, Google ADK, Pydantic AI, Microsoft Agent Framework, smolagents, LlamaIndex
    and Semantic Kernel code. AutoGen is not read; a file that imports it is a gap.

    Exits with 2 if a path or the --mcp-tools directory cannot be read. A file that cannot be
    understood becomes a gap.
    """
    _collect(lambda: ProjectCollector(paths, mcp_tools=mcp_tools), manifest, output)


_SERVER_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}")


@app.command("mcp-tools")
def mcp_tools(
    name: Annotated[
        str,
        typer.Option(help="The server's name as the configuration or the code writes it."),
    ],
    command: Annotated[
        list[str],
        typer.Argument(help="The server's command and arguments, after --.", show_default=False),
    ],
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help=(
                "A directory for DIR/NAME.json, which --mcp-tools reads, or a file path. "
                "Default: print the list."
            ),
        ),
    ] = None,
) -> None:
    """Start the one local MCP server that COMMAND names and save its tool list.

    Only tool names, readOnlyHint and destructiveHint are kept, in the file that
    `collect project --mcp-tools` reads. The server runs with your environment and your rights,
    asked only for `tools/list`, and is stopped afterwards. Remote servers are not reached.
    Needs Linux or macOS.
    Exits with 2 if the list cannot be read, and writes nothing then.
    """
    if _SERVER_NAME.fullmatch(name) is None:
        typer.echo(
            "error: --name must be a file name of letters, digits, '.', '_' and '-'", err=True
        )
        raise typer.Exit(2)
    try:
        tools = list_tools(command)
    except CollectionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(2) from error
    except KeyboardInterrupt as error:
        typer.echo("error: interrupted; the server was stopped", err=True)
        raise typer.Exit(130) from error
    content = json.dumps({"tools": tools}, indent=2, ensure_ascii=True)
    if output is None:
        typer.echo(content)
    else:
        target = output / f"{name}.json" if output.is_dir() else output
        target.write_text(f"{content}\n", encoding="utf-8")


@collect_app.command("bedrock")
def collect_bedrock(
    region: Annotated[
        list[str],
        typer.Option(help="AWS region to read, such as eu-central-1. Repeat for several regions."),
    ],
    profile: Annotated[
        list[str] | None,
        typer.Option(
            help=(
                "Named AWS profile. Default: the standard credential chain. Repeat for several "
                "accounts: each profile is one account, and its name is part of every id."
            )
        ),
    ] = None,
    output: _Output = None,
    manifest: _Manifest = None,
) -> None:
    r"""Read Amazon Bedrock agents from an AWS account, read-only. Needs wardscape\[aws].

    Exits with 2 if boto3 is missing, the credentials do not work, no region can be read or a file
    cannot be read. A region that cannot be read while others can becomes a gap. With several
    profiles, an account that cannot be read becomes a gap too, and the command exits with 2 only
    if no account can be read.
    """
    if profile is not None and len(set(profile)) > 1:
        _collect(lambda: BedrockAccountsCollector(profile, region), manifest, output)
    else:
        _collect(
            lambda: BedrockAccountCollector(region, profile[0] if profile else None),
            manifest,
            output,
        )


@collect_app.command("vertex")
def collect_vertex(
    project: Annotated[str, typer.Option(help="Google Cloud project id to read.")],
    location: Annotated[
        list[str],
        typer.Option(help="Location to read, such as europe-west4. Repeat for several locations."),
    ],
    output: _Output = None,
    manifest: _Manifest = None,
) -> None:
    r"""Read Vertex AI agents and endpoints from a project, read-only. Needs wardscape\[gcp].

    Also reads registry MCP servers, the Model Armor floor setting and the project's allow policy.
    Uses Application Default Credentials. Exits with 2 if google-auth is missing, the credentials
    do not work, no location can be read or a file cannot be read. A resource kind that cannot be
    read in one location becomes a gap.
    """
    _collect(lambda: VertexCollector(project, location), manifest, output)


@collect_app.command("azure")
def collect_azure(
    subscription: Annotated[str, typer.Option(help="Azure subscription id (a GUID) to read.")],
    resource_group: Annotated[str, typer.Option(help="Resource group that holds the accounts.")],
    account: Annotated[
        list[str] | None,
        typer.Option(help="Foundry account to read. Repeat for several; default is all."),
    ] = None,
    output: _Output = None,
    manifest: _Manifest = None,
) -> None:
    r"""Read Azure AI Foundry agents, deployments and the roles of agents from a resource group.

    Only read-only calls are made. Needs wardscape\[azure]. Uses the default Azure credential
    chain. Exits with 2 if azure-identity is missing, the credentials do not work, the accounts
    cannot be listed, no resource kind can be read or a file cannot be read. A resource kind that
    cannot be read for one account, or the role assignments of one identity, become a gap.
    """
    _collect(
        lambda: AzureFoundryCollector(subscription, resource_group, account or ()),
        manifest,
        output,
    )


class SchemaKind(StrEnum):
    SNAPSHOT = "snapshot"
    REPORT = "report"
    DIFF = "diff"
    HISTORY = "history"
    RULES = "rules"
    POLICY = "policy"


def _open_objects(document: dict[str, Any]) -> dict[str, Any]:
    """Drop `additionalProperties: false`, so a later additive key does not fail old validators."""

    def keep(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        return {
            key: value for key, value in pairs if (key, value) != ("additionalProperties", False)
        }

    return json.loads(json.dumps(document), object_pairs_hook=keep)


@app.command()
def schema(
    kind: Annotated[
        SchemaKind,
        typer.Argument(help="Which document: snapshot, report, diff, history, rules or policy."),
    ] = SchemaKind.SNAPSHOT,
) -> None:
    """Print the JSON Schema for snapshots, output, history, rule or policy files."""
    # Output schemas use serialization mode so that the computed fingerprint is described.
    match kind:
        case SchemaKind.SNAPSHOT:
            document = Snapshot.model_json_schema()
        case SchemaKind.REPORT:
            document = _open_objects(Report.model_json_schema(mode="serialization"))
        case SchemaKind.DIFF:
            document = _open_objects(Diff.model_json_schema(mode="serialization"))
        case SchemaKind.HISTORY:
            document = HistoryFile.model_json_schema()
        case SchemaKind.RULES:
            document = CustomRuleFile.model_json_schema()
        case SchemaKind.POLICY:
            document = Policy.model_json_schema()
    typer.echo(json.dumps(document, indent=2))


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(__version__)
