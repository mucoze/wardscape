#!/usr/bin/env bash
# Read-only AWS access for wardscape's scheduled scan on GitHub Actions, with no stored key.
# Run it in AWS CloudShell, signed in to the account named below. It uses the AWS CLI.
#
#   bash aws-setup.sh ci OWNER/REPO NAME [ENVIRONMENT]
#     In the account that GitHub signs in to. Creates GitHub's sign-in provider (unless it
#     exists), the role wardscape-ci, which only jobs of OWNER/REPO in ENVIRONMENT (without
#     one: on the branch main) can take, and the role wardscape-read for this account.
#     A repository created after July 15, 2026 signs in with numeric IDs in its token, so write
#     it as OWNER@OWNER_ID/REPO@REPO_ID (the IDs are in the failed sign-in's CloudTrail event,
#     or owner.id and id of gh api repos/OWNER/REPO). The match is exact.
#   bash aws-setup.sh read CI_ACCOUNT_ID NAME
#     In each further account to scan. Creates wardscape-read, which only wardscape-ci of
#     CI_ACCOUNT_ID can take. Run ci first.
#   bash aws-setup.sh remove
#     Deletes what this script created in this account.
#
# ci and read can be run again: a role this script created earlier is updated, never refused, so
# a run that stopped half way is finished by running it again. Done is printed only after the
# roles and their policies have been read back.
#
# wardscape-ci can do nothing but take wardscape-read roles. wardscape-read holds only the
# collector's read-only policy (docs/guide/aws.md). IAM roles and the provider cost nothing.
set -euo pipefail

CI_ROLE=wardscape-ci
READ_ROLE=wardscape-read
ISSUER=token.actions.githubusercontent.com
TAG="Key=created-by,Value=wardscape-aws-setup"

ACTIONS=(
  bedrock:ListAgents
  bedrock:GetAgent
  bedrock:ListAgentAliases
  bedrock:GetAgentVersion
  bedrock:ListAgentActionGroups
  bedrock:GetAgentActionGroup
  bedrock:ListAgentKnowledgeBases
  bedrock:ListKnowledgeBases
  bedrock:ListDataSources
  bedrock:GetDataSource
  bedrock:GetGuardrail
  bedrock-agentcore:ListAgentRuntimes
  bedrock-agentcore:GetAgentRuntime
  bedrock-agentcore:ListGateways
  bedrock-agentcore:GetGateway
  bedrock-agentcore:ListGatewayTargets
  bedrock-agentcore:GetGatewayTarget
  bedrock-agentcore:ListHarnesses
  bedrock-agentcore:GetHarness
  bedrock:GetModelInvocationLoggingConfiguration
  cloudtrail:DescribeTrails
  cloudtrail:GetEventSelectors
  cloudtrail:GetTrailStatus
  cloudtrail:ListEventDataStores
  guardduty:ListDetectors
  guardduty:GetDetector
  lambda:GetFunctionConfiguration
  lambda:GetPolicy
  lambda:ListAliases
  lambda:ListVersionsByFunction
  iam:GetRole
  iam:ListRolePolicies
  iam:GetRolePolicy
  iam:ListAttachedRolePolicies
  iam:GetPolicy
  iam:GetPolicyVersion
)

die() { echo "error: $*" >&2; exit 2; }
usage() { sed -n '5,16p' "$0" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

account_id() { aws sts get-caller-identity --query Account --output text; }

check_name() {
  [[ $1 =~ ^[A-Za-z0-9_-]{1,64}$ ]] || die "NAME may hold only letters, digits, _ and -, at most 64"
}

created_here() { # $1: a role name; true if this script created it
  [[ $(aws iam list-role-tags --role-name "$1" \
    --query "Tags[?Key=='created-by'].Value" --output text) == wardscape-aws-setup ]]
}

# Creates a role, or updates the trust policy of one that this script created earlier. A role that
# someone else made is left alone. IAM may need a few seconds before it accepts a role it created
# a moment ago as a principal; only that answer is retried, and it is shown only if it persists.
ensure_role() { # $1: role name, $2: trust policy file, $3: description
  local try out
  if aws iam get-role --role-name "$1" >/dev/null 2>&1; then
    created_here "$1" || die "$1 exists and was not created by this script; it is left as it is"
    aws iam update-assume-role-policy --role-name "$1" --policy-document "file://$2"
    return
  fi
  for try in 1 2 3 4 5 6; do
    if out=$(aws iam create-role --role-name "$1" --max-session-duration 3600 \
      --description "$3" --assume-role-policy-document "file://$2" --tags "$TAG" 2>&1); then
      return
    fi
    if [[ $out != *"Invalid principal"* ]] || ((try == 6)); then
      echo "$out" >&2
      die "could not create $1"
    fi
    sleep "${WARDSCAPE_RETRY_SECONDS:-5}"
  done
}

create_read_role() { # $1: the account that holds wardscape-ci
  local list="" action
  for action in "${ACTIONS[@]}"; do list+="${list:+,}\"$action\""; done
  printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":[%s],"Resource":"*"}]}\n' \
    "$list" >"$work/read-policy.json"
  printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:role/%s"},"Action":"sts:AssumeRole"}]}\n' \
    "$1" "$CI_ROLE" >"$work/read-trust.json"
  ensure_role "$READ_ROLE" "$work/read-trust.json" "wardscape scheduled scan: read-only collector policy"
  aws iam put-role-policy --role-name "$READ_ROLE" --policy-name wardscape-collector \
    --policy-document "file://$work/read-policy.json"
  aws iam get-role-policy --role-name "$READ_ROLE" --policy-name wardscape-collector >/dev/null ||
    die "$READ_ROLE has no policy after it was written"
}

ci() {
  [[ $# -eq 2 || $# -eq 3 ]] || usage
  local repo=$1 name=$2 env=${3:-} sub account provider
  [[ $repo =~ ^[A-Za-z0-9_.-]+(@[0-9]+)?/[A-Za-z0-9_.-]+(@[0-9]+)?$ ]] ||
    die "OWNER/REPO must look like owner/repository, or owner@123/repository@456 for a repository created after July 15, 2026"
  check_name "$name"
  if [[ -n $env ]]; then
    [[ $env =~ ^[A-Za-z0-9_.-]{1,255}$ ]] || die "ENVIRONMENT may hold only letters, digits, _, . and -"
    sub="repo:$repo:environment:$env"
  else
    sub="repo:$repo:ref:refs/heads/main"
  fi
  account=$(account_id)
  provider="arn:aws:iam::$account:oidc-provider/$ISSUER"
  if aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$provider" >/dev/null 2>&1; then
    echo "GitHub's sign-in provider exists in this account and is reused."
  else
    aws iam create-open-id-connect-provider --url "https://$ISSUER" \
      --client-id-list sts.amazonaws.com --tags "$TAG" >/dev/null
  fi
  printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"%s"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"%s:aud":"sts.amazonaws.com","%s:sub":"%s"}}}]}\n' \
    "$provider" "$ISSUER" "$ISSUER" "$sub" >"$work/ci-trust.json"
  printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::*:role/%s"}]}\n' \
    "$READ_ROLE" >"$work/ci-policy.json"
  ensure_role "$CI_ROLE" "$work/ci-trust.json" \
    "wardscape scheduled scan: GitHub sign-in that can only take $READ_ROLE roles"
  aws iam put-role-policy --role-name "$CI_ROLE" --policy-name assume-wardscape-read \
    --policy-document "file://$work/ci-policy.json"
  aws iam get-role-policy --role-name "$CI_ROLE" --policy-name assume-wardscape-read >/dev/null ||
    die "$CI_ROLE has no policy after it was written"
  create_read_role "$account"
  echo
  echo "Done. Only GitHub jobs whose token names $sub can sign in."
  echo "Store these two values as GitHub secrets:"
  echo "  WARDSCAPE_AWS_ROLE      arn:aws:iam::$account:role/$CI_ROLE"
  echo "  WARDSCAPE_AWS_ACCOUNTS  $name=$account"
}

read_only() {
  [[ $# -eq 2 ]] || usage
  local ci_account=$1 name=$2 account
  [[ $ci_account =~ ^[0-9]{12}$ ]] || die "CI_ACCOUNT_ID must be 12 digits"
  check_name "$name"
  account=$(account_id)
  [[ $account != "$ci_account" ]] || die "this is the account GitHub signs in to: run ci here, not read"
  create_read_role "$ci_account"
  echo
  echo "Done. Add this line to the GitHub secret WARDSCAPE_AWS_ACCOUNTS:"
  echo "  $name=$account"
}

remove() {
  [[ $# -eq 0 ]] || usage
  local account provider role
  account=$(account_id)
  for role in "$READ_ROLE" "$CI_ROLE"; do
    if aws iam get-role --role-name "$role" >/dev/null 2>&1; then
      created_here "$role" || die "$role was not created by this script; it is left as it is"
      aws iam delete-role-policy --role-name "$role" --policy-name wardscape-collector 2>/dev/null || true
      aws iam delete-role-policy --role-name "$role" --policy-name assume-wardscape-read 2>/dev/null || true
      aws iam delete-role --role-name "$role"
      echo "Deleted $role."
    fi
  done
  provider="arn:aws:iam::$account:oidc-provider/$ISSUER"
  if aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$provider" >/dev/null 2>&1; then
    if [[ $(aws iam list-open-id-connect-provider-tags --open-id-connect-provider-arn "$provider" \
      --query "Tags[?Key=='created-by'].Value" --output text) == wardscape-aws-setup ]]; then
      aws iam delete-open-id-connect-provider --open-id-connect-provider-arn "$provider"
      echo "Deleted GitHub's sign-in provider."
    else
      echo "GitHub's sign-in provider was not created by this script; it is left as it is."
    fi
  fi
}

case "${1:-}" in
  ci) shift; ci "$@" ;;
  read) shift; read_only "$@" ;;
  remove) shift; remove "$@" ;;
  *) usage ;;
esac
