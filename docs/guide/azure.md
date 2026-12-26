# Read Azure AI Foundry agents from a resource group

Install the optional Azure support, then collect a resource group with read-only calls:

```console
$ pip install 'wardscape[azure] @ git+https://github.com/mucoze/wardscape.git'
$ wardscape collect azure --subscription 00000000-0000-0000-0000-000000000000 --resource-group my-group -o snapshot.json
$ wardscape scan snapshot.json
```

Credentials come from the default Azure credential chain, such as `az login`; wardscape never
stores or prints them. The identity needs `Reader` on the resource group, which also reads role
assignments, content filter policies, diagnostic settings and Defender for AI settings, and
`Foundry User` (earlier named `Azure AI User`) on each project. The collector sends `GET` requests
that list the Foundry accounts, their projects, deployments, content filter policies, diagnostic
settings, Defender for AI settings and agents, and the role assignments of the identities that
agents run as. An agent runs as its own identity or that of its project and uses the deployment its
definition names. The tools, MCP servers, search indexes, web search and memory stores that a prompt
agent's definition lists become tools, servers, knowledge sources, an untrusted input and agent
memory; MCP approval settings become the approval of each call. Server URLs, headers, tokens and
instructions are never kept. A deployment reports whether its account accepts shared keys and
whether its content filter policy blocks direct and indirect prompt attacks. It also reports, from
its account, its `network_exposure` (`public`, `restricted` to listed addresses and networks, or
`private` behind private endpoints), whether a diagnostic setting sends the `RequestResponse` log to
a destination (`request_logging`), and whether Defender for AI protection is on
(`threat_protection`), which three rules read; network addresses, subnets and log
destinations are never kept. Built-in roles give
read, write or admin access on deployments. What a hosted agent's code chooses, custom roles and
anything else that is not mapped stays a gap that a manifest can fill. It is tested with responses
written from Microsoft's reference documentation. On Dec 25, 2026 it ran read-only against a Foundry account, and no call was refused. The test
led to two fixes: projects named `account/project` are read, and an account that leaves
`disableLocalAuth` unset is read as accepting shared keys. See the
[specification](../specs/azure-foundry-collector.md).
