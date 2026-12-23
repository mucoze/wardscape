"""Read the IAM policies of roles and the policies of Lambda functions in a CloudFormation template.

Only policy documents are read, from ``AWS::IAM::Role``, ``AWS::IAM::ManagedPolicy`` and
``AWS::IAM::Policy``, and the permissions of functions, from ``AWS::Lambda::Permission``. They are
turned into statements and dropped. Values are resolved for literals, ``Ref``, ``Fn::GetAtt``,
``Fn::Sub`` and ``Fn::Join`` over the resources of the template and the pseudo parameters; the
pseudo parameters stay as placeholders, because the deployment is not known.
Anything else becomes ``Unresolved``, which the evaluator never turns into a certain grant. The
resources of the template, such as buckets and Lambda functions, get the ARNs that policies name
them by, with the same placeholders.
"""

from collections.abc import Mapping
from typing import Any, cast

from wardscape.collectors.bedrock import (
    Arn,
    FunctionPolicy,
    IamRole,
    Ref,
    RolePolicy,
    function_arn_text,
    model_arn_text,
)
from wardscape.collectors.iam import (
    FunctionStatement,
    Reason,
    Statement,
    Unresolved,
    parse_document,
    parse_function_policy,
)

# Placeholders hold no colon, because the evaluator splits ARNs at colons to compare their parts.
_PSEUDO = {
    "AWS::Partition": "${Partition}",
    "AWS::Region": "${Region}",
    "AWS::AccountId": "${AccountId}",
}
_DEPTH = 8
_ATTACHING = frozenset({"AWS::IAM::ManagedPolicy", "AWS::IAM::Policy", "AWS::IAM::RolePolicy"})


def knowledge_base_arn(key: str) -> Arn:
    return Arn(
        f"arn:${{Partition}}:bedrock:${{Region}}:${{AccountId}}:knowledge-base/${{{key}}}",
        open_environment=True,
    )


def bucket_arn(key: str, properties: Mapping[str, Any]) -> Arn:
    name = properties.get("BucketName")
    if not isinstance(name, str) or not name:
        name = f"${{{key}}}"
    return bucket_name_arn(name)


def bucket_name_arn(name: str) -> Arn:
    return Arn(f"arn:${{Partition}}:s3:::{name}", open_environment=True)


def function_name(key: str, properties: Mapping[str, Any]) -> str:
    """The name of a function: its FunctionName, or a placeholder for the name that AWS gives."""
    name = properties.get("FunctionName")
    return name if isinstance(name, str) and name else f"${{{key}}}"


def function_arn(key: str, properties: Mapping[str, Any]) -> Arn:
    name = function_name(key, properties)
    return Arn(
        f"arn:${{Partition}}:lambda:${{Region}}:${{AccountId}}:function:{name}",
        open_environment=True,
    )


def role_arn(key: str, properties: Mapping[str, Any]) -> Arn | None:
    """The ARN that function policies name a role by, or None if its name or path is not literal."""
    name = properties.get("RoleName")
    path = properties.get("Path")
    name = f"${{{key}}}" if name is None else name
    path = "/" if path is None else path
    if not isinstance(name, str) or not name or not isinstance(path, str) or not path:
        return None
    return Arn(f"arn:${{Partition}}:iam::${{AccountId}}:role{path}{name}", open_environment=True)


def model_arn(model: str) -> Arn:
    text = model_arn_text(model, "${Partition}", "${Region}", "${AccountId}")
    return Arn(text, open_environment=True)


class Resolver:
    """Resolve the values of policy documents against the resources of a template."""

    def __init__(
        self, resources: Mapping[str, tuple[str, dict[str, Any]]], role_arns: bool = False
    ) -> None:
        self.resources = resources
        # The ARN of a role is resolved only for the principals of function permissions, so that
        # identity policies that name roles, such as for iam:PassRole, are read as before.
        self.role_arns = role_arns

    def value(self, value: Any, depth: int = 0) -> str | Unresolved:
        if isinstance(value, str):
            return value
        if depth > _DEPTH or not isinstance(value, dict) or len(cast(dict[Any, Any], value)) != 1:
            return Unresolved()
        function, argument = next(iter(cast(dict[str, Any], value).items()))
        if function == "Ref":
            return self.reference(argument)
        if function == "Fn::GetAtt":
            target = argument.split(".", 1) if isinstance(argument, str) else argument
            if isinstance(target, list) and len(cast(list[Any], target)) == 2:
                return self.attribute(*cast(list[Any], target))
        if function == "Fn::Sub":
            return self.substitute(argument, depth + 1)
        if function == "Fn::Join" and isinstance(argument, list):
            parts = cast(list[Any], argument)
            if len(parts) == 2 and isinstance(parts[0], str) and isinstance(parts[1], list):
                items = [self.value(part, depth + 1) for part in cast(list[Any], parts[1])]
                if all(isinstance(item, str) for item in items):
                    return parts[0].join(cast(list[str], items))
        return Unresolved()

    def reference(self, name: Any) -> str | Unresolved:
        if not isinstance(name, str):
            return Unresolved()
        if name in _PSEUDO:
            return _PSEUDO[name]
        resource = self.resources.get(name)
        if resource is None:
            return Unresolved()
        kind, properties = resource
        if kind == "AWS::S3::Bucket":
            bucket = properties.get("BucketName")
            return bucket if isinstance(bucket, str) and bucket else f"${{{name}}}"
        if kind == "AWS::Bedrock::KnowledgeBase":
            return f"${{{name}}}"
        if kind == "AWS::Lambda::Function":
            return function_name(name, properties)
        return Unresolved()

    def attribute(self, name: Any, attribute: Any) -> str | Unresolved:
        resource = self.resources.get(name) if isinstance(name, str) else None
        if resource is None or not isinstance(name, str):
            return Unresolved()
        kind, properties = resource
        if kind == "AWS::S3::Bucket" and attribute == "Arn":
            return bucket_arn(name, properties).value
        if kind == "AWS::Lambda::Function" and attribute == "Arn":
            return function_arn(name, properties).value
        if kind == "AWS::IAM::Role" and attribute == "Arn" and self.role_arns:
            arn = role_arn(name, properties)
            return arn.value if arn else Unresolved()
        if kind == "AWS::Bedrock::KnowledgeBase":
            if attribute == "KnowledgeBaseArn":
                return knowledge_base_arn(name).value
            if attribute == "KnowledgeBaseId":
                return f"${{{name}}}"
        return Unresolved()

    def substitute(self, argument: Any, depth: int) -> str | Unresolved:
        variables: dict[str, Any] = {}
        if isinstance(argument, list):
            parts = cast(list[Any], argument)
            if len(parts) != 2 or not isinstance(parts[1], dict):
                return Unresolved()
            variables = cast(dict[str, Any], parts[1])
            argument = parts[0]
        if not isinstance(argument, str):
            return Unresolved()
        result: list[str] = []
        text = argument
        while text:
            start = text.find("${")
            if start < 0:
                result.append(text)
                break
            end = text.find("}", start)
            if end < 0:
                return Unresolved()
            result.append(text[:start])
            name = text[start + 2 : end]
            text = text[end + 1 :]
            if name.startswith("!"):
                result.append("${" + name[1:] + "}")
                continue
            if name in variables:
                resolved = self.value(variables[name], depth + 1)
            elif "." in name:
                resolved = self.attribute(*name.split(".", 1))
            else:
                resolved = self.reference(name)
            if isinstance(resolved, Unresolved):
                return resolved
            result.append(resolved)
        return "".join(result)

    def element(self, value: Any) -> Any:
        """A list or a single value of a statement, with every entry resolved."""
        if isinstance(value, list):
            return [self.value(item) for item in cast(list[Any], value)]
        return [self.value(value)]

    def document(self, document: Any) -> tuple[Statement, ...] | None:
        """The statements of a policy document. None if the document has an unexpected shape."""
        if _is_intrinsic(document):
            return _OPEN
        if not isinstance(document, dict):
            return None
        raw: Any = cast(dict[str, Any], document).get("Statement")
        if isinstance(raw, dict):
            raw = [raw]
        if not isinstance(raw, list):
            return None
        statements: list[Any] = []
        for entry in cast(list[Any], raw):
            if _is_open(entry):
                statements.extend(_OPEN_ENTRIES)
            elif isinstance(entry, dict):
                statements.append(self.statement(cast(dict[str, Any], entry)))
            else:
                return None
        return parse_document({"Statement": statements})

    def statement(self, entry: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = {"Effect": entry.get("Effect")}
        for name in ("Action", "NotAction", "Resource", "NotResource"):
            if name in entry:
                result[name] = self.element(entry[name])
        condition = entry.get("Condition")
        if condition is not None:
            result["Condition"] = Unresolved() if _is_intrinsic(condition) else condition
        return result


def _is_open(entry: Any) -> bool:
    """A statement that is an intrinsic function, or whose effect is."""
    return _is_intrinsic(entry) or (
        isinstance(entry, dict) and _is_intrinsic(cast(dict[str, Any], entry).get("Effect"))
    )


def _is_intrinsic(value: Any) -> bool:
    if not isinstance(value, dict) or len(cast(dict[Any, Any], value)) != 1:
        return False
    key = next(iter(cast(dict[Any, Any], value)))
    return isinstance(key, str) and (key in {"Ref", "Condition"} or key.startswith("Fn::"))


# What a document that the template leaves open can be: an allow and a deny of anything.
_OPEN_ENTRIES: tuple[dict[str, Any], ...] = tuple(
    {"Effect": effect, "Action": [Unresolved()], "Resource": [Unresolved()]}
    for effect in ("Allow", "Deny")
)
_OPEN: tuple[Statement, ...] = cast(
    tuple[Statement, ...], parse_document({"Statement": list(_OPEN_ENTRIES)})
)


def role_policies(
    resources: Mapping[str, tuple[str, dict[str, Any]]], roles: tuple[IamRole, ...]
) -> tuple[RolePolicy, ...]:
    """The policies of each role of the template, from the role and from policy resources."""
    resolver = Resolver(resources)
    statements: dict[str, list[Statement]] = {role.key: [] for role in roles}
    reasons: dict[str, set[Reason]] = {role.key: set() for role in roles}

    def add(role: str, document: Any) -> None:
        parsed = resolver.document(document)
        if parsed is None:
            reasons[role].add(Reason.UNREADABLE)
        else:
            statements[role].extend(parsed)

    managed = {
        key: properties.get("PolicyDocument")
        for key, (kind, properties) in resources.items()
        if kind == "AWS::IAM::ManagedPolicy"
    }
    # A literal role name matches only a literal RoleName: a role without one gets its name at
    # deployment, and a RoleName set by a function may still resolve to any literal.
    names: dict[str, str] = {}
    dynamic = False
    for key, (kind, properties) in resources.items():
        if kind == "AWS::IAM::Role" and key in statements:
            name = properties.get("RoleName")
            if isinstance(name, str) and name:
                names[name] = key
            elif name is not None:
                dynamic = True
    for key, (kind, properties) in sorted(resources.items()):
        if kind == "AWS::IAM::Role" and key in statements:
            _read_role(key, properties, add, managed, reasons[key])
        elif kind in _ATTACHING:
            linked, open_ = _attached_roles(kind, properties, statements, names, dynamic)
            for target in linked:
                add(target, properties.get("PolicyDocument"))
            if open_:
                # The policy may belong to any role of the template, so none can be called complete.
                for found in reasons.values():
                    found.add(Reason.UNRESOLVED)
    return tuple(
        RolePolicy(
            Ref.key(role.key),
            tuple(statements[role.key]),
            tuple(sorted(reasons[role.key])),
            arn=role_arn(role.key, resources[role.key][1]) if role.key in resources else None,
        )
        for role in roles
    )


def _read_role(
    key: str,
    properties: dict[str, Any],
    add: Any,
    managed: Mapping[str, Any],
    reasons: set[Reason],
) -> None:
    if properties.get("PermissionsBoundary") is not None:
        reasons.add(Reason.BOUNDARY)
    inline = properties.get("Policies")
    if _is_intrinsic(inline):
        reasons.add(Reason.UNRESOLVED)
    for policy in cast(list[Any], inline) if isinstance(inline, list) else []:
        add(
            key,
            cast(dict[str, Any], policy).get("PolicyDocument")
            if isinstance(policy, dict)
            else None,
        )
    attached = properties.get("ManagedPolicyArns")
    if _is_intrinsic(attached):
        reasons.add(Reason.UNRESOLVED)
    for item in cast(list[Any], attached) if isinstance(attached, list) else []:
        name: Any = cast(dict[str, Any], item).get("Ref") if isinstance(item, dict) else None
        if isinstance(name, str) and name in managed:
            add(key, managed[name])
        else:
            reasons.add(Reason.NOT_IN_TEMPLATE)


def _attached_roles(
    kind: str,
    properties: dict[str, Any],
    known: Mapping[str, Any],
    names: Mapping[str, str],
    dynamic: bool,
) -> tuple[list[str], bool]:
    """The roles of the template that a policy resource names, and whether one entry is unclear.

    An entry is a role of the template by reference, by attribute or by its literal name. A literal
    name that no role has is no concern of this template, unless a role has a name that a function
    sets, which may resolve to it.
    """
    if kind == "AWS::IAM::RolePolicy":
        entries: list[Any] = [properties.get("RoleName")]
    else:
        value = properties.get("Roles")
        if not isinstance(value, list):
            return [], value is not None
        entries = cast(list[Any], value)
    roles: list[str] = []
    open_ = False
    for item in entries:
        if isinstance(item, str):
            if item in names:
                roles.append(names[item])
            elif dynamic:
                open_ = True
            continue
        name: Any = None
        if isinstance(item, dict):
            entry = cast(dict[str, Any], item)
            name = entry.get("Ref")
            attribute = entry.get("Fn::GetAtt")
            if name is None and isinstance(attribute, list) and cast(list[Any], attribute):
                name = cast(list[Any], attribute)[0]
            elif name is None and isinstance(attribute, str):
                name = attribute.split(".", 1)[0]
        if isinstance(name, str) and name in known:
            roles.append(name)
        else:
            open_ = True
    return roles, open_


# Function policies: each AWS::Lambda::Permission is one statement of the policy of its function.

# The properties that become conditions of the statement. Only their presence is read.
_CONDITIONS = (
    "SourceArn",
    "SourceAccount",
    "PrincipalOrgID",
    "EventSourceToken",
    "FunctionUrlAuthType",
    "InvokedViaFunctionUrl",
)


def function_policies(
    resources: Mapping[str, tuple[str, dict[str, Any]]],
) -> tuple[FunctionPolicy, ...]:
    """The policy of each function of the template, from the permissions that name it.

    The template holds the whole policy of a function it defines, as it holds the policies of its
    roles. A permission that names no function of the template is not its concern. One whose
    function cannot be resolved may belong to any of them, so none is complete.
    """
    resolver = Resolver(resources, role_arns=True)
    functions = sorted(
        function_arn(key, properties).value
        for key, (kind, properties) in resources.items()
        if kind == "AWS::Lambda::Function"
    )
    statements: dict[str, list[FunctionStatement]] = {arn: [] for arn in functions}
    reasons: dict[str, set[Reason]] = {arn: set() for arn in functions}
    for _, (kind, properties) in sorted(resources.items()):
        if kind != "AWS::Lambda::Permission":
            continue
        resource = _permission_function(resolver.value(properties.get("FunctionName")))
        if resource is None:
            for found in reasons.values():
                found.add(Reason.UNRESOLVED)
            continue
        owner = _owner(resource, functions)
        if owner is None:
            continue
        parsed = parse_function_policy(_permission_statement(resolver, properties), resource)
        if parsed is None:
            reasons[owner].add(Reason.UNREADABLE)
        else:
            statements[owner].extend(parsed)
    return tuple(
        FunctionPolicy(arn, tuple(statements[arn]), tuple(sorted(reasons[arn])))
        for arn in functions
    )


def _permission_function(value: str | Unresolved) -> str | None:
    """The ARN, with a version or alias if one is named, that a permission's FunctionName gives.

    Lambda takes a name, an ARN or a partial ARN (account:function:name), each with an optional
    qualifier. A name is in the account and region of the stack.
    """
    if not isinstance(value, str) or not value:
        return None
    if value.startswith("arn:"):
        text = value
    elif value.count(":") <= 1:
        text = f"arn:${{Partition}}:lambda:${{Region}}:${{AccountId}}:function:{value}"
    else:
        text = f"arn:${{Partition}}:lambda:${{Region}}:{value}"
    return text if function_arn_text(text) else None


def _owner(resource: str, functions: list[str]) -> str | None:
    """The function of the template that a permission belongs to.

    A literal ARN may name a function of the template whose partition, region and account are
    placeholders. It is linked by its name, and its statement keeps the literal ARN, so the
    evaluator treats the match as one that ignores those parts.
    """
    unqualified = function_arn_text(resource)
    if unqualified in functions:
        return unqualified
    name = str(unqualified).split(":", 5)[-1]
    return next((arn for arn in functions if arn.split(":", 5)[-1] == name), None)


def _permission_statement(resolver: Resolver, properties: dict[str, Any]) -> dict[str, Any]:
    """The policy statement that Lambda adds for a permission. Condition values are not kept."""
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Action": resolver.value(properties.get("Action")),
        "Principal": _permission_principal(resolver.value(properties.get("Principal"))),
    }
    present = [name for name in _CONDITIONS if properties.get(name) is not None]
    if present:
        statement["Condition"] = dict.fromkeys(present, True)
    return {"Statement": [statement]}


def _permission_principal(value: str | Unresolved) -> Any:
    """The Principal element for a permission's Principal: a service, an account or an ARN."""
    if isinstance(value, Unresolved):
        return {"AWS": value}
    if value == "*":
        return "*"
    if value == _PSEUDO["AWS::AccountId"]:
        return {"AWS": f"arn:{_PSEUDO['AWS::Partition']}:iam::{value}:root"}
    if value and "." in value and ":" not in value:
        return {"Service": value}
    return {"AWS": value}
