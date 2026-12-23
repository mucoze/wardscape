"""Read results from Prowler's JSON-OCSF output.

Only the check id, status, severity, check title and resource identifiers are kept. Details,
messages, resource data, labels, remediation text and account ids are dropped, because they can
repeat values of the resources.
"""

from pathlib import Path
from typing import Any, cast

from wardscape.collectors import safe_json
from wardscape.collectors.base import CollectionError
from wardscape.model.external import ExternalResult, ExternalStatus

MAX_BYTES = 100 * 1024 * 1024
_STATUSES = {status.upper(): status for status in ExternalStatus}


def load_prowler(path: Path) -> tuple[ExternalResult, ...]:
    try:
        content = path.read_bytes()
    except OSError as error:
        raise CollectionError(f"cannot read {path}: {error.strerror}") from error
    try:
        if len(content) > MAX_BYTES:
            raise CollectionError(f"larger than {MAX_BYTES // (1024 * 1024)} MB")
        document = safe_json.load(content)
        if not isinstance(document, list):
            raise CollectionError("must be a list of findings")
        return tuple(_result(item, index) for index, item in enumerate(cast(list[Any], document)))
    except CollectionError as error:
        raise CollectionError(f"invalid Prowler output {path}: {error}") from error


def _result(item: Any, index: int) -> ExternalResult:
    location = f"finding {index}"
    check_id = _text(_field(item, "metadata", "event_code"))
    if not check_id:
        raise CollectionError(f"{location}: metadata.event_code is missing")
    status = _STATUSES.get(_text(_field(item, "status_code")) or "")
    if status is None:
        raise CollectionError(f"{location}: status_code must be PASS, FAIL or MANUAL")
    resources = _field(item, "resources")
    uids = tuple(
        uid
        for resource in (cast(list[Any], resources) if isinstance(resources, list) else [])
        if (uid := _text(_field(resource, "uid")))
    )
    return ExternalResult(
        check_id=check_id,
        status=status,
        muted=_text(_field(item, "status")) == "Suppressed",
        severity=(_text(_field(item, "severity")) or "unknown").lower(),
        title=_text(_field(item, "finding_info", "title")) or check_id,
        resource_uids=uids,
    )


def _field(value: Any, *path: str) -> Any:
    for name in path:
        if not isinstance(value, dict):
            return None
        value = cast(dict[str, Any], value).get(name)
    return value


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None
