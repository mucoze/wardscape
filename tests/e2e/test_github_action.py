"""The composite action in action.yml and the scripts it runs.

Intent: teams add wardscape to a workflow with one `uses:` line; the action installs the code of
its own checkout, scans the given files with the usual options, can write SARIF and reaches no
network beyond installing hash-pinned dependencies and, with `aws-regions`, the AWS read calls.
"""

import json
import os
import re
import subprocess
import sys
import tomllib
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


def test_sarif_files_of_one_upload_get_distinct_automation_ids(tmp_path: Path) -> None:
    """GitHub refuses a folder upload whose SARIF files share an automation id."""
    second = tmp_path / "sub" / "vulnerable.json"
    second.parent.mkdir()
    second.write_bytes((FLEET / "vulnerable.json").read_bytes())
    (tmp_path / "a.json").write_bytes((FLEET / "vulnerable.json").read_bytes())
    result = run_scan(
        tmp_path, paths="a.json\nsub/vulnerable.json\n", format="sarif", output_dir="out"
    )
    assert result.returncode == 0, result.stderr
    ids = {
        p.name: json.loads(p.read_text())["runs"][0]["automationDetails"]["id"]
        for p in (tmp_path / "out").iterdir()
    }
    assert ids == {
        "a.json.sarif": "wardscape/a.json/",
        "sub__vulnerable.json.sarif": "wardscape/sub__vulnerable.json/",
    }


def test_single_sarif_file_keeps_no_automation_id(tmp_path: Path) -> None:
    """A repository that uploads one file today keeps its alerts, so the run gets no id."""
    result = run_scan(tmp_path, paths=fleet(tmp_path), format="sarif", output_dir="out")
    assert result.returncode == 0, result.stderr
    (report,) = (tmp_path / "out").iterdir()
    assert "automationDetails" not in json.loads(report.read_text())["runs"][0]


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


# Intent (docs/specs/scheduled-scan.md): the action reads AWS accounts with collect bedrock and
# scans the snapshot with the listed files. AWS is a stand-in collect command that records its
# arguments and writes a recorded snapshot; scan is the real one.
DESK = ROOT / "examples" / "service-desk"


def stand_in_venv(tmp_path: Path, *, collect_exit: int = 0) -> dict[str, str]:
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").symlink_to(sys.executable)
    real = Path(sys.prefix) / "bin" / "wardscape"
    wrapper = venv / "bin" / "wardscape"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        'if [ "$1" = collect ]; then\n'
        '  printf "%s\\n" "$*" >> "$CALLS"\n'
        f"  [ {collect_exit} -ne 0 ] && exit {collect_exit}\n"
        '  for a in "$@"; do case "$a" in --output) next=1 ;; *) '
        '[ -n "${next:-}" ] && cp "$SNAPSHOT" "$a" && next= ;; esac; done\n'
        "  exit 0\n"
        "fi\n"
        f'exec "{real}" "$@"\n'
    )
    wrapper.chmod(0o755)
    return {
        "PATH": os.environ["PATH"],
        "VENV_DIR": str(venv),
        "CALLS": str(tmp_path / "calls"),
        "SNAPSHOT": str(FLEET / "vulnerable.json"),
        "GITHUB_OUTPUT": str(tmp_path / "github_output"),
    }


def run_with_env(
    tmp_path: Path, env: dict[str, str], **inputs: str
) -> subprocess.CompletedProcess[str]:
    env = {**env, **{f"INPUT_{k.upper()}": v for k, v in inputs.items()}}
    return subprocess.run(  # noqa: S603
        ["bash", str(SCAN)],  # noqa: S607
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_each_profile_and_region_reaches_collect_and_the_snapshot_is_scanned_with_the_paths(
    tmp_path: Path,
) -> None:
    (tmp_path / "desk.yaml").write_bytes((DESK / "hardened.yaml").read_bytes())
    result = run_with_env(
        tmp_path,
        stand_in_venv(tmp_path),
        paths="desk.yaml",
        aws_profiles="sandbox\nsecond\n",
        aws_regions="eu-north-1\neu-central-1",
        format="json",
        output_dir="out",
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "calls").read_text().splitlines() == [
        "collect bedrock --region=eu-north-1 --region=eu-central-1"
        " --profile=sandbox --profile=second --output wardscape-aws.json"
    ]
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == [
        "desk.yaml.json",
        "wardscape-aws.json.json",
    ]


def test_a_failed_collection_exits_two_after_the_listed_files_are_scanned(tmp_path: Path) -> None:
    result = run_with_env(
        tmp_path,
        stand_in_venv(tmp_path, collect_exit=2),
        paths=str(DESK / "hardened.yaml"),
        aws_regions="eu-north-1",
        format="json",
        output_dir="out",
    )
    assert result.returncode == 2
    assert len(list((tmp_path / "out").iterdir())) == 1
    assert "collecting the AWS accounts failed" in result.stderr


def test_aws_regions_alone_is_enough_and_profiles_without_regions_is_an_error(
    tmp_path: Path,
) -> None:
    alone = run_with_env(tmp_path, stand_in_venv(tmp_path), aws_regions="eu-north-1")
    assert alone.returncode == 0, alone.stderr
    other = tmp_path / "other"
    other.mkdir()
    lonely = run_with_env(other, stand_in_venv(other), aws_profiles="sandbox")
    assert lonely.returncode == 2
    assert not (other / "calls").exists()


def test_a_profile_that_does_not_exist_exits_two_and_is_not_repeated(tmp_path: Path) -> None:
    canary = "CANARY-profile-7f3a"
    env = {
        "PATH": os.environ["PATH"],
        "VENV_DIR": str(Path(sys.prefix)),
        "AWS_CONFIG_FILE": str(tmp_path / "empty-config"),
        "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "empty-credentials"),
    }
    result = run_with_env(tmp_path, env, aws_profiles=canary, aws_regions="eu-north-1")
    assert result.returncode == 2
    assert canary not in result.stdout + result.stderr


# Intent (docs/specs/scheduled-scan.md): with history-dir the step summary holds the six history
# counts and the date of the compared run, here for a real two-run history of the service desk
# example.
def test_summary_holds_the_counts_of_two_runs_of_the_service_desk_example(tmp_path: Path) -> None:
    env = {**stand_in_venv(tmp_path), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}
    for example in ("vulnerable", "hardened"):
        (tmp_path / "desk.yaml").write_bytes((DESK / f"{example}.yaml").read_bytes())
        result = run_with_env(tmp_path, env, paths="desk.yaml", history_dir="memory")
        assert result.returncode == 0, result.stderr
    rows = [
        line
        for line in (tmp_path / "summary.md").read_text().splitlines()
        if line.startswith("| `")
    ]
    assert rows == [
        "| `desk.yaml` | 29 | 0 | 0 | 0 | 0 | 0 | history started |",
        "| `desk.yaml` | 0 | 0 | 0 | 29 | 0 | 0 | 2026-01-01T00:00:00Z |",
    ]


def test_without_history_dir_the_summary_stays_empty(tmp_path: Path) -> None:
    env = {**stand_in_venv(tmp_path), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}
    result = run_with_env(tmp_path, env, paths=str(DESK / "hardened.yaml"))
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "summary.md").exists()


def test_a_file_that_cannot_be_scanned_gets_no_summary_row_and_no_traceback(
    tmp_path: Path,
) -> None:
    env = {**stand_in_venv(tmp_path), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}
    result = run_with_env(tmp_path, env, paths="missing.yaml", history_dir="memory")
    assert result.returncode == 2
    assert "Traceback" not in result.stderr
    assert "| `missing.yaml`" not in (tmp_path / "summary.md").read_text()


def install(tmp_path: Path, **inputs: str) -> list[str]:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "python3").write_text(
        "#!/usr/bin/env bash\n"
        '[ "$1" = -c ] && exit 0\n'
        '[ "$1" = -m ] && [ "$2" = venv ] && mkdir -p "$3/bin" && cp "$0" "$3/bin/python"'
        " && exit 0\n"
        'echo "keys=${AWS_ACCESS_KEY_ID-}${AWS_SECRET_ACCESS_KEY-}${AWS_SESSION_TOKEN-}'
        '${ACTIONS_ID_TOKEN_REQUEST_URL-}${ACTIONS_ID_TOKEN_REQUEST_TOKEN-} $@"'
        ' >> "$CALLS"\n'
    )
    (fake_bin / "python3").chmod(0o755)
    env = {
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "VENV_DIR": str(tmp_path / "venv"),
        "CALLS": str(tmp_path / "calls"),
        "AWS_ACCESS_KEY_ID": "AKIACANARY",
        "AWS_SECRET_ACCESS_KEY": "secretcanary",
        "AWS_SESSION_TOKEN": "tokencanary",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://canary.invalid/token",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "idtokencanary",
        **{f"INPUT_{k.upper()}": v for k, v in inputs.items()},
    }
    subprocess.run(["bash", str(ROOT / "action" / "install.sh")], env=env, check=True)  # noqa: S603, S607
    return (tmp_path / "calls").read_text().splitlines()


def test_install_without_aws_regions_skips_boto3_but_still_removes_the_variables(
    tmp_path: Path,
) -> None:
    hashed, _own = install(tmp_path)
    assert "aws-requirements.txt" not in hashed
    assert hashed.startswith("keys= ")


def test_install_with_aws_regions_adds_the_hash_pinned_boto3_and_removes_the_variables(
    tmp_path: Path,
) -> None:
    hashed, _own = install(tmp_path, aws_regions="eu-north-1")
    assert hashed.startswith("keys= ")
    assert "--require-hashes" in hashed
    assert f"-r {ROOT}/action/aws-requirements.txt" in hashed
    text = (ROOT / "action" / "aws-requirements.txt").read_text()
    pinned = re.findall(r"^([a-z0-9-]+)==", text, flags=re.MULTILINE)
    assert {"boto3", "botocore", "s3transfer", "jmespath"} <= set(pinned)
    assert text.count("--hash=sha256:") >= len(pinned)


def pins(name: str) -> dict[str, tuple[str, set[str]]]:
    """Version and sha256 hashes of each package that an Action requirements file pins."""
    text = (ROOT / "action" / name).read_text()
    entries = re.finditer(
        r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)[^\n]*\n((?:[ \t][^\n]*\n?)*)", text, flags=re.MULTILINE
    )
    return {m[1].lower(): (m[2], set(re.findall(r"sha256:([0-9a-f]{64})", m[3]))) for m in entries}


# Intent (docs/specs/scheduled-scan.md, Install): pip --require-hashes refuses an install whose
# requirements leave out a dependency, so each file lists the whole closure. Dependabot updates
# uv.lock and recompiles the file in one pull request; one that changes only one side fails here.
@pytest.mark.parametrize(
    ("name", "table", "key"),
    [
        ("requirements.txt", "dependencies", None),
        ("aws-requirements.txt", "optional-dependencies", "aws"),
        ("build-requirements.txt", "dev-dependencies", "build"),
    ],
)
def test_action_requirements_pin_the_uv_lock_closure_with_its_versions_and_hashes(
    name: str, table: str, key: str | None
) -> None:
    lock = {p["name"]: p for p in tomllib.loads((ROOT / "uv.lock").read_text())["package"]}
    roots = lock["wardscape"][table]
    if key:
        roots = roots[key]
    closure: set[str] = set()
    pending = [root["name"] for root in roots]
    while pending:
        package = pending.pop()
        if package not in closure:
            closure.add(package)
            pending += [dependency["name"] for dependency in lock[package].get("dependencies", [])]
    pinned = pins(name)
    assert set(pinned) == closure
    for package, (version, hashes) in pinned.items():
        files = [lock[package].get("sdist"), *lock[package].get("wheels", [])]
        locked = {file["hash"].removeprefix("sha256:") for file in files if file}
        assert (version, hashes) == (lock[package]["version"], locked), package


def test_action_requirement_sources_repeat_the_dependencies_of_pyproject() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    project = pyproject["project"]
    for name, expected in (
        ("requirements.in", project["dependencies"]),
        ("aws-requirements.in", project["optional-dependencies"]["aws"]),
        ("build-requirements.in", pyproject["dependency-groups"]["build"]),
    ):
        text = (ROOT / "action" / name).read_text()
        assert [line for line in text.splitlines() if not line.startswith("#")] == expected, name
