"""Attach results of other tools to the resources of a snapshot. Has no knowledge of files."""

from wardscape.model.external import ExternalFinding, ExternalResult


def node_for(uid: str) -> str | None:
    """The id that the account collector gives the resource with this ARN, if any."""
    parts = uid.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return None
    service, resource = parts[2], parts[5]
    kind, _, rest = resource.partition("/")
    if service == "bedrock" and kind == "agent" and rest:
        return f"agent/{parts[3]}/{rest.split('/', 1)[0]}"
    if service == "bedrock" and kind == "knowledge-base" and rest:
        return f"index/{parts[3]}/{rest.split('/', 1)[0]}"
    if service == "iam" and kind == "role" and rest:
        return f"identity/{rest.rsplit('/', 1)[-1]}"
    if service == "s3" and not parts[3] and not parts[4] and kind:
        return f"store/{kind}"
    return None


def attach(
    results: tuple[ExternalResult, ...], node_ids: set[str]
) -> tuple[tuple[ExternalFinding, ...], int]:
    """Results on resources of the snapshot, and the number of results that matched none."""
    attached: set[ExternalFinding] = set()
    unmatched = 0
    for result in results:
        matches = {node for uid in result.resource_uids if (node := node_for(uid)) in node_ids}
        if not matches:
            unmatched += 1
        for node in matches:
            attached.add(
                ExternalFinding(
                    check_id=result.check_id,
                    status=result.status,
                    muted=result.muted,
                    severity=result.severity,
                    title=result.title,
                    node_id=node,
                )
            )
    ordered = sorted(attached, key=lambda item: (item.node_id, item.check_id, item.status))
    return tuple(ordered), unmatched
