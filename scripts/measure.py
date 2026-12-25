"""Measure scan time and peak memory of wardscape on generated estates (ADR 0002).

Not part of the per-change gate: the largest size takes minutes. Run it with
`uv run python scripts/measure.py`. Every measurement runs in its own process, so the peak memory
that the operating system reports belongs to that one scan. Results print as a Markdown table;
`--output` also writes them as JSON.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

FORMATS = ("text", "json", "sarif", "html")
COLLECTED_AT = "2026-01-01T00:00:00Z"

# Budget per size: (scan seconds, peak MiB). Load, analysis and rendering of one format must fit
# the seconds; the process must stay under the MiB. A size that misses a budget becomes a fix task.
BUDGETS: dict[int, tuple[float, float]] = {100: (10, 256), 1000: (60, 1024), 5000: (300, 2048)}


def build_estate(agents: int) -> dict[str, Any]:
    """Repeat the vulnerable fleet-finance example once per agent, with shared models.

    Each copy keeps its own identity, inputs, knowledge index, three tools, store, business
    system and destination, so every agent gives the rules the same kinds of path to find.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    def node(kind: str, node_id: str, name: str, **fields: Any) -> None:
        nodes.append(
            {"kind": kind, "id": node_id, "name": name, "provenance": "declared", **fields}
        )

    def edge(source: str, target: str, kind: str, **fields: Any) -> None:
        edges.append(
            {"source": source, "target": target, "kind": kind, "provenance": "declared", **fields}
        )

    node("ai_application", "app/estate", "Generated estate")
    models = max(1, agents // 100)
    for number in range(models):
        node(
            "model_deployment",
            f"model/{number:04d}",
            f"Chat model {number}",
            prompt_attack_filter=False,
            key_access_enabled=True,
        )
    for index in range(agents):
        tag = f"{index:05d}"
        agent, identity = f"agent/{tag}", f"identity/{tag}"
        email, documents = f"input/{tag}-email", f"input/{tag}-documents"
        index_id, store, system = f"index/{tag}", f"store/{tag}", f"system/{tag}"
        destination, users = f"destination/{tag}", f"users/{tag}"
        lookup, update, send = f"tool/{tag}-lookup", f"tool/{tag}-update", f"tool/{tag}-send"
        model = f"model/{index % models:04d}"

        node("agent", agent, f"Credit assistant {tag}", audit_logging=index % 2 == 0)
        node("identity", identity, f"Credit assistant identity {tag}")
        node("external_input", email, f"Customer email {tag}", trust="untrusted")
        node("external_input", documents, f"Customer documents {tag}", trust="untrusted")
        node(
            "knowledge_source",
            index_id,
            f"Contract index {tag}",
            tenant_isolation="not_enforced",
            separates_untrusted_content=False,
            per_user_authorization=False,
            key_access_enabled=True,
        )
        node("tool", lookup, f"Look up contract {tag}", origin="application", effect="read")
        node(
            "tool",
            update,
            f"Update credit terms {tag}",
            origin="application",
            effect="irreversible",
        )
        node("tool", send, f"Send email {tag}", origin="application", effect="irreversible")
        node("data_store", store, f"Contract database {tag}", sensitivity="confidential")
        node("business_system", system, f"Credit API {tag}")
        node(
            "external_destination",
            destination,
            f"Customer mail {tag}",
            recipients_restricted=False,
        )
        node("user_group", users, f"Sales {tag}")

        edge("app/estate", agent, "contains")
        edge(agent, model, "uses_model")
        edge(agent, identity, "runs_as")
        edge(agent, email, "ingests")
        edge(agent, index_id, "retrieves_from")
        edge(index_id, documents, "ingests")
        edge(index_id, store, "ingests")
        edge(agent, lookup, "can_invoke", approval="none")
        edge(agent, update, "can_invoke", approval="none")
        edge(agent, send, "can_invoke", approval="none")
        edge(lookup, store, "reads")
        edge(update, system, "writes")
        edge(send, destination, "sends_to")
        edge(identity, store, "has_role_on", access="read")
        edge(users, agent, "can_use")

    return {
        "schema_version": "0.8",
        "collected_at": COLLECTED_AT,
        "source": f"generated estate, {agents} agents",
        "nodes": nodes,
        "edges": edges,
    }


def _child(output_format: str, path: Path) -> None:
    """Scan one snapshot in this process and print the timings as JSON."""
    from wardscape.checks.registry import load_rules
    from wardscape.collectors.fixture import FixtureCollector
    from wardscape.engine import analyze
    from wardscape.reporting.html import render_html
    from wardscape.reporting.sarif import render_sarif
    from wardscape.reporting.text import render_text

    started = time.perf_counter()
    snapshot = FixtureCollector(path).collect()
    loaded = time.perf_counter()
    report = analyze(snapshot)
    analyzed = time.perf_counter()
    match output_format:
        case "text":
            rendered = render_text(report)
        case "json":
            rendered = report.model_dump_json(indent=2, ensure_ascii=True)
        case "sarif":
            rendered = render_sarif(report, load_rules(), path)
        case "html":
            rendered = render_html(report)
        case _:
            raise SystemExit(f"unknown format: {output_format}")
    finished = time.perf_counter()
    print(
        json.dumps(
            {
                "load_s": loaded - started,
                "analyze_s": analyzed - loaded,
                "render_s": finished - analyzed,
                "output_bytes": len(rendered.encode("utf-8")),
                "findings": len(report.findings),
                "resources": report.resource_count,
            }
        )
    )


def _measure(output_format: str, path: Path, log: Path) -> dict[str, Any]:
    """Run one scan in a child process and return its timings and peak memory."""
    script = str(Path(__file__).resolve())
    with log.open("wb") as stderr:
        # The arguments are this interpreter, this script and a path we generated ourselves.
        process = subprocess.Popen(  # noqa: S603
            [sys.executable, script, "--child", output_format, str(path)],
            stdout=subprocess.PIPE,
            stderr=stderr,
        )
        if process.stdout is None:
            raise RuntimeError("the child process has no output pipe")
        output = process.stdout.read()
        _, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    if process.returncode != 0:
        raise SystemExit(f"scan failed for {output_format} on {path.name}, see {log}")
    result: dict[str, Any] = json.loads(output)
    # ru_maxrss is in KiB on Linux and in bytes on macOS.
    divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
    result["peak_mib"] = usage.ru_maxrss / divisor
    return result


def _verdict(agents: int, seconds: float, peak_mib: float) -> str:
    if agents not in BUDGETS:
        return "no budget"
    budget_seconds, budget_mib = BUDGETS[agents]
    missed = [
        name
        for name, value, limit in (
            ("time", seconds, budget_seconds),
            ("memory", peak_mib, budget_mib),
        )
        if value > limit
    ]
    return "within budget" if not missed else "over " + " and ".join(missed) + " budget"


def _table(rows: list[dict[str, Any]]) -> str:
    lines = [
        "| agents | resources | run | format | load s | analyze s | render s | scan s | "
        "peak MiB | budget |",
        "|---:|---:|---:|---|---:|---:|---:|---:|---:|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['agents']} | {row['resources']} | {row['run']} | {row['format']} | "
            f"{row['load_s']:.2f} | {row['analyze_s']:.2f} | {row['render_s']:.2f} | "
            f"{row['scan_s']:.2f} | {row['peak_mib']:.0f} | {row['verdict']} |"
        )
    return "\n".join(lines)


def main(argv: list[str]) -> None:
    if argv[:1] == ["--child"]:
        _child(argv[1], Path(argv[2]))
        return
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sizes", type=int, nargs="+", default=[100, 1000, 5000])
    parser.add_argument("--repeat", type=int, default=1, help="Runs of each measurement.")
    parser.add_argument("--workdir", type=Path, help="Where to write snapshots and logs.")
    parser.add_argument("--output", type=Path, help="Also write the results as JSON here.")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="wardscape-measure-") as scratch:
        workdir = args.workdir or Path(scratch)
        workdir.mkdir(parents=True, exist_ok=True)
        rows: list[dict[str, Any]] = []
        for agents in args.sizes:
            estate = build_estate(agents)
            path = workdir / f"estate-{agents}.json"
            path.write_text(json.dumps(estate, indent=1), encoding="utf-8")
            for run in range(1, args.repeat + 1):
                for output_format in FORMATS:
                    log = workdir / f"stderr-{agents}-{output_format}-{run}.log"
                    result = _measure(output_format, path, log)
                    scan = result["load_s"] + result["analyze_s"] + result["render_s"]
                    row = {
                        "agents": agents,
                        "resources": result["resources"],
                        "run": run,
                        "format": output_format,
                        **{key: result[key] for key in ("load_s", "analyze_s", "render_s")},
                        "scan_s": scan,
                        "peak_mib": result["peak_mib"],
                        "findings": result["findings"],
                        "output_bytes": result["output_bytes"],
                        "verdict": _verdict(agents, scan, result["peak_mib"]),
                    }
                    rows.append(row)
                    print(
                        f"{agents} agents, run {run}, {output_format}: scan {scan:.2f} s, "
                        f"peak {result['peak_mib']:.0f} MiB",
                        file=sys.stderr,
                        flush=True,
                    )
    print(_table(rows))
    if args.output is not None:
        args.output.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
