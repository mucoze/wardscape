"""The composite action in action.yml and the scripts it runs.

Intent: teams add wardscape to a workflow with one `uses:` line; the action installs the code of
its own checkout, scans the given files with the usual options, can write SARIF and reaches no
network beyond installing hash-pinned dependencies.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
FLEET = ROOT / "examples" / "fleet-finance"
SCAN = ROOT / "action" / "scan.sh"


def run_scan(tmp_path: Path, **inputs: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ["PATH"],
        "VENV_DIR": str(Path(sys.prefix)),
        "GITHUB_OUTPUT": str(tmp_path / "github_output"),
        **{f"INPUT_{k.upper()}": v for k, v in inputs.items()},
    }
    return subprocess.run(  # noqa: S603
        ["bash", str(SCAN)],  # noqa: S607
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def default_step_env(**given: str) -> dict[str, str]:
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    step = next(s for s in action["runs"]["steps"] if s.get("id") == "scan")
    env: dict[str, str] = {}
    for key, expr in step["env"].items():
        match = re.fullmatch(r"\$\{\{ inputs\.([\w-]+) \}\}", expr)
        if match:
            name = match.group(1)
            default: str = action["inputs"][name].get("default", "")
            env[key] = given.get(name.replace("-", "_"), default)
    return env


def run_with_defaults(tmp_path: Path, **inputs: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ["PATH"],
        "VENV_DIR": str(Path(sys.prefix)),
        "GITHUB_OUTPUT": str(tmp_path / "github_output"),
        **default_step_env(**inputs),
    }
    return subprocess.run(  # noqa: S603
        ["bash", str(SCAN)],  # noqa: S607
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def incomplete_snapshot(tmp_path: Path) -> str:
    snapshot = json.loads((FLEET / "hardened.json").read_text())
    for edge in snapshot["edges"]:
        edge.pop("approval", None)
    path = tmp_path / "incomplete.json"
    path.write_text(json.dumps(snapshot))
    return str(path)


def fleet(_tmp: Path) -> str:
    return str(FLEET / "wardscape.yaml")


def test_sarif_is_written_per_file_without_touching_stdout(tmp_path: Path) -> None:
    second = tmp_path / "dir with space" / "vulnerable.json"
    second.parent.mkdir()
    second.write_bytes((FLEET / "vulnerable.json").read_bytes())
    result = run_scan(
        tmp_path, paths=f"{fleet(tmp_path)}\n{second}\n", format="sarif", output_dir="out"
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    reports = sorted(p.name for p in (tmp_path / "out").iterdir())
    assert len(reports) == 2
    assert all(name.endswith(".sarif") for name in reports)
    for report in (tmp_path / "out").iterdir():
        assert json.loads(report.read_text())["version"] == "2.1.0"
    assert (tmp_path / "github_output").read_text() == "results-dir=out\n"


def test_unreadable_file_exits_two_after_scanning_every_other_file(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    result = run_scan(
        tmp_path,
        paths=f"{missing}\n{fleet(tmp_path)}",
        format="json",
        output_dir="out",
        fail_on="high",
    )
    assert result.returncode == 2
    assert any(p.stat().st_size > 0 for p in (tmp_path / "out").iterdir())


def test_fail_on_threshold_exits_one(tmp_path: Path) -> None:
    result = run_scan(tmp_path, paths=fleet(tmp_path), fail_on="low")
    assert result.returncode == 1
    assert "Analyzed 16 resources" in result.stdout


def test_only_paths_given_scans_with_every_other_default(tmp_path: Path) -> None:
    result = run_with_defaults(tmp_path, paths=fleet(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "Analyzed 16 resources" in result.stdout


def test_fail_on_unknown_true_exits_one_on_an_incomplete_snapshot(tmp_path: Path) -> None:
    result = run_with_defaults(
        tmp_path, paths=incomplete_snapshot(tmp_path), fail_on_unknown="true"
    )
    assert result.returncode == 1


def test_fail_on_unknown_false_exits_zero_on_an_incomplete_snapshot(tmp_path: Path) -> None:
    result = run_with_defaults(
        tmp_path, paths=incomplete_snapshot(tmp_path), fail_on_unknown="false"
    )
    assert result.returncode == 0, result.stderr


def test_fail_on_unknown_other_than_true_or_false_is_an_error(tmp_path: Path) -> None:
    result = run_with_defaults(tmp_path, paths=fleet(tmp_path), fail_on_unknown="yes")
    assert result.returncode == 2
    assert "yes" not in result.stderr


def test_input_values_are_never_run_as_shell_code(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    run_scan(tmp_path, paths=f"$(touch {marker})\n`touch {marker}`; touch {marker}")
    assert not marker.exists()


def test_empty_path_list_is_an_error(tmp_path: Path) -> None:
    assert run_scan(tmp_path, paths="\n").returncode == 2


def test_unknown_format_is_an_error(tmp_path: Path) -> None:
    assert run_scan(tmp_path, paths=fleet(tmp_path), format="xml").returncode == 2


def test_action_runs_no_other_action_and_every_dependency_is_hash_pinned() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    assert all("uses" not in step for step in action["runs"]["steps"])
    for name, minimum in (("requirements.txt", 10), ("build-requirements.txt", 4)):
        text = (ROOT / "action" / name).read_text()
        lines = [line for line in text.splitlines() if not line.startswith("#")]
        entries = re.split(r"\n(?=[A-Za-z0-9])", "\n".join(lines).strip())
        assert len(entries) > minimum
        for entry in entries:
            assert "==" in entry.split()[0]
            assert "--hash=sha256:" in entry


def test_install_builds_wardscape_from_the_checkout_and_never_names_a_release(
    tmp_path: Path,
) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    calls = tmp_path / "calls"
    (fake_bin / "python3").write_text(
        "#!/usr/bin/env bash\n"
        '[ "$1" = -c ] && exit 0\n'
        '[ "$1" = -m ] && [ "$2" = venv ] && mkdir -p "$3/bin" && cp "$0" "$3/bin/python"'
        " && exit 0\n"
        'echo "$@" >> "$CALLS"\n'
    )
    (fake_bin / "python3").chmod(0o755)
    env = {
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "VENV_DIR": str(tmp_path / "venv"),
        "CALLS": str(calls),
    }
    subprocess.run(  # noqa: S603
        ["bash", str(ROOT / "action" / "install.sh")],  # noqa: S607
        env=env,
        check=True,
    )
    hashed, own = calls.read_text().splitlines()
    assert "--require-hashes" in hashed
    assert f"-r {ROOT}/action/requirements.txt -r {ROOT}/action/build-requirements.txt" in hashed
    assert "--no-deps --no-build-isolation" in own
    assert own.endswith(f" {ROOT}")
    assert "wardscape==" not in calls.read_text()


def test_scripts_make_no_network_call_of_their_own() -> None:
    for name in ("install.sh", "scan.sh"):
        text = (ROOT / "action" / name).read_text()
        assert not re.search(r"\b(curl|wget|nc)\b|https?://", text), name


@pytest.mark.parametrize("name", ["install.sh", "scan.sh"])
def test_scripts_parse(name: str) -> None:
    subprocess.run(["bash", "-n", str(ROOT / "action" / name)], check=True)  # noqa: S603, S607


def test_history_dir_keeps_one_history_file_per_scanned_path(tmp_path: Path) -> None:
    second = tmp_path / "dir with space" / "vulnerable.json"
    second.parent.mkdir()
    second.write_bytes((FLEET / "vulnerable.json").read_bytes())
    for _ in range(2):
        result = run_scan(
            tmp_path,
            paths=f"{fleet(tmp_path)}\n{second}\n",
            format="json",
            output_dir="out",
            history_dir="memory",
        )
        assert result.returncode == 0, result.stderr
    names = sorted(p.name for p in (tmp_path / "memory").iterdir())
    assert len(names) == 2 and all(name.endswith(".history.json") for name in names)
    assert any(name.endswith("__vulnerable.json.history.json") for name in names)
    for name in names:
        document = json.loads((tmp_path / "memory" / name).read_text())
        assert document["history_version"] == 1 and len(document["runs"]) == 1
    labels = {
        item["history"]["label"]
        for report in (tmp_path / "out").iterdir()
        for item in json.loads(report.read_text())["findings"]
        if item["history"]
    }
    assert labels == {"new"}  # the second scan repeats the run of the first


def test_without_history_dir_no_history_is_written(tmp_path: Path) -> None:
    result = run_with_defaults(tmp_path, paths=fleet(tmp_path), format="json")
    assert result.returncode == 0, result.stderr
    assert sorted(p.name for p in tmp_path.iterdir() if "history" in p.name) == []
