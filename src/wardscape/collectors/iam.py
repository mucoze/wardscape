"""Turn the statements of IAM policies into access on the resources of a snapshot.

Pure functions: no files, no network, no AWS SDK. Policies are read by collectors, parsed into
``Statement`` records and dropped; the result holds only levels on node ids and reasons from a fixed
list (docs/specs/iam-policies.md, ADR 0010). Whatever the evaluator cannot decide makes access
possible but never certain, so that it can never lead to a pass. The statements of a function
policy that name a role join that role's statements (ADR 0012).
"""

import json
import re
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any, cast

from wardscape.model.nodes import AccessLevel

MAX_STATEMENTS = 200
MAX_PATTERNS = 2000
MAX_PATTERN_LENGTH = 1024


class Reason(StrEnum):
    """Why access could not be decided. The texts name no value from a policy."""

    CONDITION = "a statement has a condition"
    NOT_ELEMENT = "a statement uses NotAction or NotResource"
    DENY = "a deny statement may remove access"
    UNRESOLVED = "a policy value is only known at deployment or when it is used"
    ENVIRONMENT = "a statement names a partition, region or account that the template leaves open"
    UNCLASSIFIED = "an action is not classified"
    BEYOND = "a wildcard reaches resources outside the snapshot"
    BOUNDARY = "a permissions boundary is set"
    BUCKET_POLICY = "a bucket policy can grant more and is not read"
    FUNCTION_POLICY = "a function policy can grant more and is not read"
    EVERYONE = "a function policy grants access to any principal"
    PRINCIPAL = "a function policy names a principal that may be the role"
    UNREADABLE = "a policy document could not be read"
    OTHER_ACCOUNT = "the role belongs to another account"
    NOT_IN_TEMPLATE = "a managed policy is not part of the template"
    UNTARGETED = "access to a resource of an agent could not be evaluated"


class Unresolved:
    """A value that a template leaves open, such as an intrinsic function that cannot be solved."""


class TargetKind(StrEnum):
    KNOWLEDGE_BASE = "knowledge_base"
    MODEL = "model"
    BUCKET = "bucket"
    FUNCTION = "function"


@dataclass(frozen=True)
class Statement:
    allow: bool
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    negated_actions: bool = False
    negated_resources: bool = False
    conditional: bool = False
    # Something in the statement is only known at deployment. ``open_actions`` says that it is an
    # action, so that the statement may name any action.
    unresolved: bool = False
    open_actions: bool = False


@dataclass(frozen=True)
class Target:
    node_id: str
    kind: TargetKind
    arn: str
    # True when partition, region or account in the ARN are placeholders of a template.
    open_environment: bool = False


@dataclass(frozen=True)
class Grant:
    node_id: str
    # None: the role may have access, but its level is not certain.
    access: AccessLevel | None


@dataclass(frozen=True)
class Evaluation:
    grants: tuple[Grant, ...]
    reasons: tuple[Reason, ...]


_R, _W, _A = AccessLevel.READ, AccessLevel.WRITE, AccessLevel.ADMIN

# Levels follow what the rule compares, not the access levels of the IAM reference: using a model
# is read. Sources: the Service Authorization Reference of Amazon S3 and Amazon Bedrock.
_KNOWLEDGE_BASE = {
    "bedrock:retrieve": _R,
    "bedrock:retrieveandgenerate": _R,
    "bedrock:getknowledgebase": _R,
    "bedrock:listdatasources": _R,
    "bedrock:getdatasource": _R,
    "bedrock:getingestionjob": _R,
    "bedrock:listingestionjobs": _R,
    "bedrock:getknowledgebasedocuments": _R,
    "bedrock:listknowledgebasedocuments": _R,
    "bedrock:startingestionjob": _W,
    "bedrock:ingestknowledgebasedocuments": _W,
    "bedrock:deleteknowledgebasedocuments": _W,
    "bedrock:updateknowledgebase": _W,
    "bedrock:deleteknowledgebase": _W,
    "bedrock:createdatasource": _W,
    "bedrock:updatedatasource": _W,
    "bedrock:deletedatasource": _W,
    "bedrock:tagresource": _W,
    "bedrock:untagresource": _W,
}
_MODEL = {
    "bedrock:invokemodel": _R,
    "bedrock:invokemodelwithresponsestream": _R,
    "bedrock:converse": _R,
    "bedrock:conversestream": _R,
    "bedrock:counttokens": _R,
    "bedrock:getfoundationmodel": _R,
}
_BUCKET = {
    "s3:listbucket": _R,
    "s3:listbucketversions": _R,
    "s3:listbucketmultipartuploads": _R,
    "s3:getbucketlocation": _R,
    "s3:getbuckettagging": _R,
    "s3:getbucketversioning": _R,
    "s3:getbucketacl": _R,
    "s3:getbucketpolicy": _R,
    "s3:putbucketversioning": _W,
    "s3:putbuckettagging": _W,
    "s3:putlifecycleconfiguration": _W,
    "s3:putencryptionconfiguration": _W,
    "s3:deletebucket": _W,
    "s3:putbucketpolicy": _A,
    "s3:deletebucketpolicy": _A,
    "s3:putbucketacl": _A,
    "s3:putbucketpublicaccessblock": _A,
    "s3:putbucketownershipcontrols": _A,
}
_OBJECT = {
    "s3:getobject": _R,
    "s3:getobjectversion": _R,
    "s3:getobjecttagging": _R,
    "s3:getobjectattributes": _R,
    "s3:getobjectacl": _R,
    "s3:listmultipartuploadparts": _R,
    "s3:putobject": _W,
    "s3:deleteobject": _W,
    "s3:deleteobjectversion": _W,
    "s3:abortmultipartupload": _W,
    "s3:putobjecttagging": _W,
    "s3:deleteobjecttagging": _W,
    "s3:restoreobject": _W,
    "s3:replicateobject": _W,
    "s3:putobjectlegalhold": _W,
    "s3:putobjectretention": _W,
    "s3:putobjectacl": _A,
    "s3:putobjectversionacl": _A,
    "s3:bypassgovernanceretention": _A,
}
# Actions on a function, its versions and aliases, and its durable executions. Invoking a function
# is using it, so it is read, as for a model. Source: the Service Authorization Reference of Lambda.
_FUNCTION = {
    "lambda:invokefunction": _R,
    "lambda:invokeasync": _R,
    "lambda:invokefunctionurl": _R,
    "lambda:getfunction": _R,
    "lambda:getfunctionconfiguration": _R,
    "lambda:getfunctioncodesigningconfig": _R,
    "lambda:getfunctionconcurrency": _R,
    "lambda:getfunctioneventinvokeconfig": _R,
    "lambda:getfunctionrecursionconfig": _R,
    "lambda:getfunctionscalingconfig": _R,
    "lambda:getfunctionurlconfig": _R,
    "lambda:getalias": _R,
    "lambda:getpolicy": _R,
    "lambda:getresourcepolicy": _R,
    "lambda:getprovisionedconcurrencyconfig": _R,
    "lambda:getruntimemanagementconfig": _R,
    "lambda:getdurableexecution": _R,
    "lambda:getdurableexecutionhistory": _R,
    "lambda:getdurableexecutionstate": _R,
    "lambda:getdurableexecutionjob": _R,
    "lambda:listaliases": _R,
    "lambda:listversionsbyfunction": _R,
    "lambda:listfunctioneventinvokeconfigs": _R,
    "lambda:listfunctionurlconfigs": _R,
    "lambda:listprovisionedconcurrencyconfigs": _R,
    "lambda:listdurableexecutionjobs": _R,
    "lambda:listdurableexecutionsbyfunction": _R,
    "lambda:listtags": _R,
    "lambda:createfunction": _W,
    "lambda:updatefunctioncode": _W,
    "lambda:updatefunctionconfiguration": _W,
    "lambda:updatefunctioncodesigningconfig": _W,
    "lambda:deletefunction": _W,
    "lambda:publishversion": _W,
    "lambda:createalias": _W,
    "lambda:updatealias": _W,
    "lambda:deletealias": _W,
    "lambda:putfunctionconcurrency": _W,
    "lambda:deletefunctionconcurrency": _W,
    "lambda:putfunctioneventinvokeconfig": _W,
    "lambda:updatefunctioneventinvokeconfig": _W,
    "lambda:deletefunctioneventinvokeconfig": _W,
    "lambda:putfunctioncodesigningconfig": _W,
    "lambda:deletefunctioncodesigningconfig": _W,
    "lambda:putfunctionrecursionconfig": _W,
    "lambda:putfunctionscalingconfig": _W,
    "lambda:putprovisionedconcurrencyconfig": _W,
    "lambda:deleteprovisionedconcurrencyconfig": _W,
    "lambda:putruntimemanagementconfig": _W,
    "lambda:tagresource": _W,
    "lambda:untagresource": _W,
    "lambda:canceldurableexecutionjob": _W,
    "lambda:stopdurableexecutionsbyfunction": _W,
    "lambda:checkpointdurableexecution": _W,
    "lambda:deletedurableexecution": _W,
    "lambda:pausedurableexecution": _W,
    "lambda:resumedurableexecution": _W,
    "lambda:stopdurableexecution": _W,
    "lambda:senddurableexecutioncallbackfailure": _W,
    "lambda:senddurableexecutioncallbackheartbeat": _W,
    "lambda:senddurableexecutioncallbacksuccess": _W,
    "lambda:addpermission": _A,
    "lambda:removepermission": _A,
    "lambda:putresourcepolicy": _A,
    "lambda:deleteresourcepolicy": _A,
    "lambda:createfunctionurlconfig": _A,
    "lambda:updatefunctionurlconfig": _A,
    "lambda:deletefunctionurlconfig": _A,
    "lambda:enablereplication": _A,
    "lambda:disablereplication": _A,
}
_KNOWN = frozenset({*_KNOWLEDGE_BASE, *_MODEL, *_BUCKET, *_OBJECT, *_FUNCTION})
_READ_VERBS = ("get", "list", "describe", "head")
_ALL = "*all*"
_UNCLASSIFIED = "*unclassified*"


@dataclass(frozen=True)
class _Scope:
    service: str
    actions: dict[str, AccessLevel]
    # The part of the target that the statement's resource must match: the objects of a bucket, or
    # a function together with its versions and aliases.
    objects: bool = False
    qualifiers: bool = False


def _scopes(kind: TargetKind) -> tuple[_Scope, ...]:
    if kind is TargetKind.KNOWLEDGE_BASE:
        return (_Scope("bedrock", _KNOWLEDGE_BASE),)
    if kind is TargetKind.MODEL:
        return (_Scope("bedrock", _MODEL),)
    if kind is TargetKind.FUNCTION:
        return (_Scope("lambda", _FUNCTION, qualifiers=True),)
    return (_Scope("s3", _BUCKET), _Scope("s3", _OBJECT, objects=True))


# Text matching


_STARS = re.compile(r"\*{2,}")


def _reachable(pattern: str, text: str, ignore_case: bool) -> set[int]:
    """Positions in the pattern after it consumed all of the text (`*` and `?` as in IAM)."""
    # A run of stars means the same as one star, and walking all of them costs a step per star for
    # every character of the text.
    pattern = _STARS.sub("*", pattern)
    if ignore_case:
        pattern, text = pattern.lower(), text.lower()
    states = _closure(pattern, {0})
    for char in text:
        step: set[int] = set()
        for position in states:
            if position >= len(pattern):
                continue
            if pattern[position] == "*":
                step.add(position)
            elif pattern[position] in {"?", char}:
                step.add(position + 1)
        states = _closure(pattern, step)
        if not states:
            break
    return states


def _closure(pattern: str, positions: set[int]) -> set[int]:
    result = set(positions)
    for position in sorted(positions):
        while position < len(pattern) and pattern[position] == "*":
            position += 1
            result.add(position)
    return result


def _matches(pattern: str, text: str, ignore_case: bool = False) -> bool:
    pattern = _STARS.sub("*", pattern)
    return len(pattern) in _reachable(pattern, text, ignore_case)


def _may_match(pattern: str, prefix: str, ignore_case: bool = False) -> bool:
    """Whether some text that starts with the prefix matches the pattern."""
    return bool(_reachable(pattern, prefix, ignore_case))


def _covers(pattern: str, prefix: str, ignore_case: bool = False) -> bool:
    """Whether every text that starts with the prefix matches the pattern."""
    return pattern.endswith("*") and _matches(pattern, prefix, ignore_case)


def _qualifies(pattern: str, arn: str) -> bool:
    """Whether the pattern matches a version or alias of the function, `<arn>:<qualifier>`.

    A qualifier holds no colon, so the rest of the pattern after the prefix must not need one.
    """
    pattern = _STARS.sub("*", pattern)
    return any(
        position < len(pattern) and ":" not in pattern[position:]
        for position in _reachable(pattern, arn + ":", ignore_case=False)
    )


# A masked segment stands for one partition, region or account. It is not a wildcard, because a
# wildcard reaches across colons and would let the pattern of one resource match another one.
_MASKED = "\x00"


def _mask(arn: str) -> str:
    parts = arn.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn":
        parts[1] = parts[3] = parts[4] = _MASKED
    return ":".join(parts)


# Matching of a resource


class _Match(StrEnum):
    NONE = "none"
    LOOSE = "loose"
    UNCERTAIN = "uncertain"
    PARTIAL = "partial"
    FULL = "full"


_STRENGTH = [_Match.NONE, _Match.LOOSE, _Match.UNCERTAIN, _Match.PARTIAL, _Match.FULL]


def _resource_match(statement: Statement, target: Target, scope: _Scope) -> _Match:
    if statement.unresolved:
        return _Match.UNCERTAIN
    best = _Match.NONE
    for pattern in statement.resources:
        found = _pattern_match(pattern, target, scope)
        if _STRENGTH.index(found) > _STRENGTH.index(best):
            best = found
    if not statement.negated_resources:
        return best
    # NotResource: what the patterns leave out. It can say nothing certain about the target.
    return _Match.NONE if best is _Match.FULL else _Match.UNCERTAIN


def _pattern_match(pattern: str, target: Target, scope: _Scope) -> _Match:
    found = _arn_match(pattern, target.arn, scope)
    loose = target.open_environment and found is _Match.NONE
    if loose and _arn_match(_mask(pattern), _mask(target.arn), scope) is not _Match.NONE:
        return _Match.LOOSE
    return found


def _arn_match(pattern: str, arn: str, scope: _Scope) -> _Match:
    if scope.objects:
        text = arn + "/"
        if _covers(pattern, text):
            return _Match.FULL
        return _Match.PARTIAL if _may_match(pattern, text) else _Match.NONE
    if scope.qualifiers:
        # Lambda compares the function (`<arn>`) and its versions and aliases (`<arn>:<qualifier>`)
        # separately, so a pattern must match both forms to match the whole function.
        whole = _matches(pattern, arn)
        if whole and _covers(pattern, arn + ":"):
            return _Match.FULL
        return _Match.PARTIAL if whole or _qualifies(pattern, arn) else _Match.NONE
    return _Match.FULL if _matches(pattern, arn) else _Match.NONE


# Matching of actions


@dataclass(frozen=True)
class _Actions:
    keys: frozenset[str]
    # Keys that the statement may match without knowing it (NotAction).
    uncertain: bool = False


def _statement_actions(statement: Statement, scope: _Scope) -> _Actions:
    """Which actions of the scope a statement names, with _ALL and _UNCLASSIFIED as pseudo keys."""
    everything = frozenset({*scope.actions, _ALL, _UNCLASSIFIED})
    if statement.open_actions:
        return _Actions(everything, uncertain=True)
    keys: set[str] = set()
    for pattern in statement.actions:
        keys |= _pattern_actions(pattern, scope)
    if statement.negated_actions:
        return _Actions(everything - keys, uncertain=True)
    return _Actions(frozenset(keys))


def _pattern_actions(pattern: str, scope: _Scope) -> set[str]:
    prefix = f"{scope.service}:"
    if not _may_match(pattern, prefix, ignore_case=True):
        return set()
    if _covers(pattern, prefix, ignore_case=True):
        return {*scope.actions, _ALL, _UNCLASSIFIED}
    matched = {name for name in scope.actions if _matches(pattern, name, ignore_case=True)}
    name_part = pattern.lower().partition(":")[2]
    literal = name_part.split("*", 1)[0].split("?", 1)[0]
    is_pattern = "*" in pattern or "?" in pattern
    if is_pattern:
        reads_only = literal.startswith(_READ_VERBS) and all(
            scope.actions[name] is _R for name in matched
        )
        highest = max((scope.actions[name].rank for name in matched), default=-1)
        if not reads_only and highest < _A.rank:
            matched.add(_UNCLASSIFIED)
    elif not matched and not name_part.startswith(_READ_VERBS) and pattern.lower() not in _KNOWN:
        # A literal action that no table knows. One that another table knows acts on another
        # resource type, and a read by name is not stated for this resource.
        matched.add(_UNCLASSIFIED)
    return matched


def _level(key: str, scope: _Scope) -> AccessLevel | None:
    if key in {_ALL, _UNCLASSIFIED}:
        return _A
    return scope.actions.get(key)


# Evaluation


def evaluate(statements: tuple[Statement, ...], targets: tuple[Target, ...]) -> Evaluation:
    """The access of a role to each target, and why some of it could not be decided."""
    grants: list[Grant] = []
    reasons: set[Reason] = set()
    # What a statement names does not depend on the target, so it is worked out once per scope.
    named = _Named(statements)
    for target in targets:
        certain, possible, why = _target_access(statements, target, named)
        if possible is None:
            continue
        if certain is possible:
            grants.append(Grant(target.node_id, possible))
        else:
            grants.append(Grant(target.node_id, None))
            reasons |= why
    if any(statement.allow and _reaches_beyond(statement, targets) for statement in statements):
        reasons.add(Reason.BEYOND)
    if any(statement.unresolved for statement in statements):
        reasons.add(Reason.UNRESOLVED)
    return Evaluation(tuple(grants), tuple(sorted(reasons)))


class _Named:
    """The actions that each statement names in a scope, kept for the targets of one evaluation."""

    def __init__(self, statements: tuple[Statement, ...]) -> None:
        self.statements = statements
        self._seen: dict[tuple[int, int], _Actions] = {}

    def of(self, index: int, scope: _Scope) -> _Actions:
        # The tables are module constants, so a table identifies its scope.
        key = (index, id(scope.actions))
        if key not in self._seen:
            self._seen[key] = _statement_actions(self.statements[index], scope)
        return self._seen[key]


def _target_access(
    statements: tuple[Statement, ...], target: Target, named: _Named
) -> tuple[AccessLevel | None, AccessLevel | None, set[Reason]]:
    """The certain and the possible level of a role on one target, and what made the gap."""
    certain: AccessLevel | None = None
    possible: AccessLevel | None = None
    why: set[Reason] = set()
    for scope in _scopes(target.kind):
        sure_level, possible_level, reasons = _scope_access(statements, target, scope, named)
        certain = _highest(certain, sure_level)
        possible = _highest(possible, possible_level)
        why |= reasons
    return certain, possible, why


def _highest(left: AccessLevel | None, right: AccessLevel | None) -> AccessLevel | None:
    if left is None or (right is not None and right.rank > left.rank):
        return right
    return left


def _scope_access(
    statements: tuple[Statement, ...], target: Target, scope: _Scope, named: _Named
) -> tuple[AccessLevel | None, AccessLevel | None, set[Reason]]:
    # Per action: granted for sure, granted at all, removed for sure, maybe removed.
    keys = (*scope.actions, _ALL, _UNCLASSIFIED)
    sure: set[str] = set()
    granted: set[str] = set()
    removed: set[str] = set()
    maybe_removed: set[str] = set()
    tags: dict[str, set[Reason]] = {key: set() for key in keys}
    for index, statement in enumerate(statements):
        match = _resource_match(statement, target, scope)
        if match is _Match.NONE:
            continue
        actions = named.of(index, scope)
        exact = (
            not statement.conditional
            and not actions.uncertain
            and not statement.negated_resources
            and not statement.unresolved
        )
        for key in actions.keys:
            if statement.allow:
                granted.add(key)
                if exact and match in {_Match.FULL, _Match.PARTIAL} and key != _UNCLASSIFIED:
                    sure.add(key)
                else:
                    tags[key] |= _allow_tags(statement, match, key)
            elif exact and match is _Match.FULL:
                removed.add(key)
            else:
                maybe_removed.add(key)
                tags[key].add(Reason.DENY)
    sure_level: AccessLevel | None = None
    possible_level: AccessLevel | None = None
    for key in keys:
        level = _level(key, scope)
        if level is None or key in removed:
            continue
        if key in granted:
            possible_level = _highest(possible_level, level)
        if key in sure and key not in maybe_removed:
            sure_level = _highest(sure_level, level)
    reasons: set[Reason] = set()
    for key in keys:
        level = _level(key, scope)
        if level is None or key in removed or key not in granted:
            continue
        is_sure = key in sure and key not in maybe_removed
        if not is_sure and (sure_level is None or level.rank > sure_level.rank):
            reasons |= tags[key]
    return sure_level, possible_level, reasons


def _allow_tags(statement: Statement, match: _Match, key: str) -> set[Reason]:
    tags: set[Reason] = set()
    if key == _UNCLASSIFIED:
        tags.add(Reason.UNCLASSIFIED)
    if statement.conditional:
        tags.add(Reason.CONDITION)
    if statement.negated_actions or statement.negated_resources:
        tags.add(Reason.NOT_ELEMENT)
    if statement.unresolved:
        tags.add(Reason.UNRESOLVED)
    if match is _Match.LOOSE:
        tags.add(Reason.ENVIRONMENT)
    return tags


def _reaches_beyond(statement: Statement, targets: tuple[Target, ...]) -> bool:
    """Whether an Allow names an action of a covered service on more than the targets."""
    if not _names_covered_action(statement):
        return False
    if statement.negated_resources or statement.unresolved:
        return True
    for pattern in statement.resources:
        if "*" not in pattern and "?" not in pattern:
            continue
        if not any(_inside(pattern, target) for target in targets):
            return True
    return False


def _names_covered_action(statement: Statement) -> bool:
    if statement.open_actions or statement.negated_actions:
        return True
    return any(
        _pattern_actions(pattern, scope) - {_UNCLASSIFIED}
        for pattern in statement.actions
        for kind in TargetKind
        for scope in _scopes(kind)
    )


def _inside(pattern: str, target: Target) -> bool:
    """Whether the pattern names the target, or a part of it, with no wildcard before that.

    A part is an object of a bucket, or a version or alias of a function.
    """
    arn = target.arn
    if target.open_environment:
        pattern, arn = _mask(pattern), _mask(arn)
    if not pattern.startswith(arn):
        return False
    rest = pattern[len(arn) :]
    if target.kind is TargetKind.BUCKET:
        return rest == "" or rest.startswith("/")
    if target.kind is TargetKind.FUNCTION:
        return rest == "" or rest.startswith(":")
    return rest == ""


# Parsing


def parse_document(document: object) -> tuple[Statement, ...] | None:
    """The statements of a policy document, or None if it has an unexpected shape.

    A value that is an ``Unresolved`` makes only its statement unresolved.
    """
    if isinstance(document, str | bytes):
        try:
            document = json.loads(document)
        except ValueError:
            return None
    if not isinstance(document, dict):
        return None
    raw: Any = cast(dict[str, Any], document).get("Statement")
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list) or not raw:
        return None
    items = cast(list[Any], raw)
    if len(items) > MAX_STATEMENTS:
        return None
    statements: list[Statement] = []
    patterns = 0
    for item in items:
        statement = _parse_statement(item)
        if statement is None:
            return None
        patterns += len(statement.actions) + len(statement.resources)
        if patterns > MAX_PATTERNS:
            return None
        statements.append(statement)
    return tuple(statements)


def _parse_statement(item: object) -> Statement | None:
    if not isinstance(item, dict):
        return None
    entry = cast(dict[str, Any], item)
    effect = entry.get("Effect")
    if not isinstance(effect, str) or effect not in {"Allow", "Deny"}:
        return None
    if ("Action" in entry) == ("NotAction" in entry) or ("Resource" in entry) == (
        "NotResource" in entry
    ):
        return None
    actions, open_actions = _values(entry.get("Action", entry.get("NotAction")))
    resources, open_resources = _values(
        entry.get("Resource", entry.get("NotResource")), variables=True
    )
    if actions is None or resources is None:
        return None
    condition: Any = entry.get("Condition")
    if condition is not None and not isinstance(condition, dict | Unresolved):
        return None
    return Statement(
        allow=effect == "Allow",
        actions=actions,
        resources=resources,
        negated_actions="NotAction" in entry,
        negated_resources="NotResource" in entry,
        conditional=bool(cast(Any, condition)),
        unresolved=open_actions or open_resources or isinstance(condition, Unresolved),
        open_actions=open_actions,
    )


# An IAM policy variable such as ${aws:PrincipalTag/team} is filled in when a request is made. A
# template placeholder has no colon, so the two cannot be mistaken.
_VARIABLE = re.compile(r"\$\{[^}]*:[^}]*\}")


def _values(value: object, variables: bool = False) -> tuple[tuple[str, ...] | None, bool]:
    """Text values of a policy element, and whether one of them is not known until later.

    That is a value that a template leaves open and, with ``variables``, a policy variable.
    """
    items = cast(list[Any], value) if isinstance(value, list) else [value]
    texts: list[str] = []
    opened = False
    for item in items:
        if isinstance(item, Unresolved):
            opened = True
        elif isinstance(item, str) and item and len(item) <= MAX_PATTERN_LENGTH:
            texts.append(item)
            opened = opened or (variables and bool(_VARIABLE.search(item)))
        else:
            return None, False
    return tuple(texts), opened


# Function policies (docs/specs/iam-policies.md, section 9, and ADR 0012)


@dataclass(frozen=True)
class FunctionStatement:
    """A statement of the resource policy of a Lambda function, version or alias.

    ``principals`` are the AWS principals that it names. A service, a web identity or a canonical
    user is never a role, so they are dropped.
    """

    statement: Statement
    principals: tuple[str, ...] = ()
    # `*`, alone or as an AWS principal.
    everyone: bool = False
    # NotPrincipal. Naming a role there does not leave out its sessions, so nothing is left out.
    negated: bool = False
    # A principal that a template leaves open.
    open_principal: bool = False
    # An action or a condition that a template leaves open.
    open_values: bool = False


_PRINCIPAL_KEYS = frozenset({"AWS", "Service", "Federated", "CanonicalUser"})


def parse_function_policy(document: object, resource: str) -> tuple[FunctionStatement, ...] | None:
    """The statements of a function policy, or None if the document has an unexpected shape.

    A function policy governs only the function, version or alias that it belongs to, so each
    statement names ``resource``, whatever its own Resource says.
    """
    if isinstance(document, str | bytes):
        try:
            document = json.loads(document)
        except ValueError:
            return None
    if not isinstance(document, dict):
        return None
    raw: Any = cast(dict[str, Any], document).get("Statement")
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list) or len(cast(list[Any], raw)) > MAX_STATEMENTS:
        return None
    statements: list[FunctionStatement] = []
    patterns = 0
    for item in cast(list[Any], raw):
        parsed = _parse_function_statement(item, resource)
        if parsed is None:
            return None
        patterns += len(parsed.statement.actions) + len(parsed.principals)
        if patterns > MAX_PATTERNS:
            return None
        statements.append(parsed)
    return tuple(statements)


def _parse_function_statement(item: object, resource: str) -> FunctionStatement | None:
    if not isinstance(item, dict):
        return None
    entry = cast(dict[str, Any], item)
    effect = entry.get("Effect")
    if not isinstance(effect, str) or effect not in {"Allow", "Deny"}:
        return None
    if ("Action" in entry) == ("NotAction" in entry):
        return None
    if ("Principal" in entry) == ("NotPrincipal" in entry):
        return None
    actions, open_actions = _values(entry.get("Action", entry.get("NotAction")))
    principals = _principals(entry.get("Principal", entry.get("NotPrincipal")))
    if actions is None or principals is None:
        return None
    condition: Any = entry.get("Condition")
    if condition is not None and not isinstance(condition, dict | Unresolved):
        return None
    texts, everyone, open_principal = principals
    # Not marked unresolved: that would make the statement reach every target, and its resource
    # is known. The caller reports open values instead.
    statement = Statement(
        allow=effect == "Allow",
        actions=actions,
        resources=(resource,),
        negated_actions="NotAction" in entry,
        conditional=bool(cast(Any, condition)),
        open_actions=open_actions,
    )
    return FunctionStatement(
        statement,
        principals=texts,
        everyone=everyone,
        negated="NotPrincipal" in entry,
        open_principal=open_principal,
        open_values=open_actions or isinstance(condition, Unresolved),
    )


def _principals(value: object) -> tuple[tuple[str, ...], bool, bool] | None:
    """The AWS principals of a Principal element, whether it names everyone, and if it is open."""
    if value == "*":
        return (), True, False
    if isinstance(value, Unresolved):
        return (), False, True
    if not isinstance(value, dict) or not value:
        return None
    texts: list[str] = []
    everyone = opened = False
    for key, item in cast(dict[Any, Any], value).items():
        if key not in _PRINCIPAL_KEYS:
            return None
        found, open_value = _values(item)
        if found is None:
            return None
        if key != "AWS":
            continue
        opened = opened or open_value
        for text in found:
            if text == "*":
                everyone = True
            else:
                texts.append(text)
    return tuple(texts), everyone, opened


class _Who(StrEnum):
    NONE = "none"
    ROLE = "role"
    MAYBE = "maybe"
    OPEN = "open"
    EVERYONE = "everyone"
    ALL_BUT = "all_but"
    # The account of the role, and an account that may be it.
    ACCOUNT = "account"
    SOME_ACCOUNT = "some_account"


# An Allow for an account delegates to the identity policies of its principals; a Deny for an
# account covers every principal of it.
_ALLOWED_ACCOUNT = {_Who.ACCOUNT: _Who.NONE, _Who.SOME_ACCOUNT: _Who.NONE}
_DENIED_ACCOUNT = {_Who.ACCOUNT: _Who.ROLE, _Who.SOME_ACCOUNT: _Who.MAYBE}


_ACCOUNT = re.compile(r"[0-9]{12}")


def role_statements(
    policy: tuple[FunctionStatement, ...], role: str | None, open_environment: bool = False
) -> tuple[tuple[Statement, ...], set[Reason]]:
    """The statements of a function policy that apply to a role, and why others may apply too.

    ``role`` is the ARN of the role, or None when its name is only known at deployment, and
    ``open_environment`` says that its account is a template placeholder. Within an account a
    grant to the role's ARN needs no identity policy, so it counts as the role's own statement. A
    grant to an account adds nothing: in the role's account it delegates to the identity policies,
    which are evaluated already, and another account is not the role's. A deny for the role's
    account applies to the role. A grant to everyone, or to a principal that may be the role, is
    not the role's excess but may be its access: it adds no relationship and a reason that keeps
    the role from passing.
    """
    statements: list[Statement] = []
    reasons: set[Reason] = set()
    for item in policy:
        who = _who(item, role, open_environment)
        statement = item.statement
        if who is _Who.NONE:
            continue
        if who is _Who.ROLE or (who is _Who.EVERYONE and not statement.allow):
            statements.append(statement)
            if item.open_values:
                reasons.add(Reason.UNRESOLVED)
        elif not statement.allow:
            # A deny that may apply to the role can only make its access uncertain.
            statements.append(replace(statement, conditional=True))
        elif who in {_Who.EVERYONE, _Who.ALL_BUT}:
            reasons.add(Reason.EVERYONE)
        elif who is _Who.OPEN:
            reasons.add(Reason.UNRESOLVED)
        else:
            reasons.add(Reason.PRINCIPAL)
    return tuple(statements), reasons


def _who(item: FunctionStatement, role: str | None, open_environment: bool) -> _Who:
    if item.negated:
        return _Who.ALL_BUT
    accounts = _ALLOWED_ACCOUNT if item.statement.allow else _DENIED_ACCOUNT
    found = {_principal(text, role, open_environment) for text in item.principals}
    found = {accounts.get(who, who) for who in found}
    if _Who.ROLE in found:
        return _Who.ROLE
    if item.everyone:
        return _Who.EVERYONE
    if item.open_principal:
        return _Who.OPEN
    return _Who.MAYBE if _Who.MAYBE in found else _Who.NONE


def _principal(text: str, role: str | None, open_environment: bool) -> _Who:
    """Whether an AWS principal is the role, may be it, or is not it, or the role's account."""
    if _ACCOUNT.fullmatch(text):
        return _account(text, role, open_environment)
    parts = text.split(":", 5)
    # IAM refuses wildcards inside a principal, so one there is not understood.
    if len(parts) != 6 or parts[0] != "arn" or "*" in text or "?" in text:
        return _Who.MAYBE
    service, account, resource = parts[2], parts[4], parts[5]
    if service == "iam" and resource == "root":
        return _account(account, role, open_environment)
    kind, _, rest = resource.partition("/")
    if (service, kind) == ("iam", "role"):
        name, session = rest.rsplit("/", 1)[-1], False
    elif (service, kind) == ("sts", "assumed-role"):
        name, session = rest.split("/", 1)[0], True
    elif service in {"iam", "sts"}:
        # A user, a federated user or another kind of IAM principal.
        return _Who.NONE
    else:
        return _Who.MAYBE
    role_parts = role.split(":", 5) if role is not None else []
    if len(role_parts) != 6:
        return _Who.MAYBE
    role_account, role_name = role_parts[4], role_parts[5].rsplit("/", 1)[-1]
    # IAM role names are unique without regard to case, and the path is not part of the name.
    if name.lower() != role_name.lower():
        return _Who.NONE
    if account == role_account:
        # A session ARN names one session of the role only.
        return _Who.MAYBE if session else _Who.ROLE
    return _Who.MAYBE if open_environment else _Who.NONE


def _account(account: str, role: str | None, open_environment: bool) -> _Who:
    role_parts = role.split(":", 5) if role is not None else []
    if len(role_parts) != 6:
        return _Who.SOME_ACCOUNT
    if account == role_parts[4]:
        return _Who.ACCOUNT
    return _Who.SOME_ACCOUNT if open_environment else _Who.NONE
