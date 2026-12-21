# Snyk Admin MCP Server

An MCP server for Snyk group admins. Every change goes through a dry run first.

## What it can do

- **Orgs:** list orgs and integrations, create orgs, compare orgs with a standard org to find the ones that differ, copy settings (Requesting Access, ignores, notifications, Snyk Code, Open Source languages, Secrets, IaC) to one org or many at once, review or set Requesting Access and ignore settings (such as counting only ignores made in the Snyk app or API) across many orgs, clone integrations between orgs, and review or set integrations' pull request check settings across many orgs.
- **Projects:** find projects by name, tag, origin, or attributes; add or remove tags; set criticality, environment, lifecycle, test frequency, and owner; review pull request check settings; move projects between orgs.
- **People and activity:** list org and group members and their roles, see everywhere one person has access in a group, list invites that haven't been accepted, and search audit logs. These are read-only: the server can't add, change, or remove anyone's access.
- **Ignores:** find issues and ignore Open Source issues and Snyk Code findings, each with a required reason and expiry; review Open Source ignores; undo a batch of ignores the server made; and list and copy Snyk Code ignores. Ignores are only ever added: the server never changes or removes an existing one, except when undoing its own.
- **Security checks:** list service accounts (without their credentials), installed Snyk Apps, and Broker connections.
- **Assets:** search, classify, label, and tag repositories, images, and packages, in both the Asset API and the Inventory API.
- **Collections:** list, create, and update project collections.

**[TOOLS.md](TOOLS.md) lists every tool, what it does, and the details that matter when you use it. [PERMISSIONS.md](PERMISSIONS.md) lists the permissions each tool needs.**

## Install

You need a Snyk token whose role covers the tools you'll use (a service account is best; see [PERMISSIONS.md](PERMISSIONS.md)), and your [region](https://docs.snyk.io/snyk-data-and-governance/regional-hosting-and-data-residency): `us-01` (app.snyk.io, the default), `us-02` (app.us.snyk.io), `eu-01` (app.eu.snyk.io), or `au-01` (app.au.snyk.io).

### Claude Desktop

1. Download the `.mcpb` file from the [latest release](https://github.com/snyk-ps/snyk-admin-mcp/releases/latest) and double-click it.
2. Enter your token, and your region if it isn't `us-01`.

### Other MCP clients

Needs Node.js 22+ and git. Add to your client's MCP config:

```json
{
  "mcpServers": {
    "snyk-admin": {
      "command": "npx",
      "args": ["-y", "github:snyk-ps/snyk-admin-mcp"],
      "env": { "SNYK_API_TOKEN": "your-token", "SNYK_API_REGION": "us-01" }
    }
  }
}
```

- Add `#vX.Y.Z` to pin a release. The first start builds the server; run `npx -y github:snyk-ps/snyk-admin-mcp --version` once beforehand so your client doesn't time out.
- Config shapes vary: VS Code uses a `servers` key, and on Windows you may need `"command": "cmd"` with `"/c", "npx"` at the start of `args`.

### From source

```bash
git clone https://github.com/snyk-ps/snyk-admin-mcp.git && cd snyk-admin-mcp && npm install
```

Use the config above with `"command": "node"` and `"args": ["/path/to/snyk-admin-mcp/dist/index.js"]`, or put the variables in a `.env` file in the project root. `npm run bundle` builds the Claude Desktop bundle.

## Changes: dry run, then apply

Tools that change Snyk (marked ✎ in [TOOLS.md](TOOLS.md)) work in two steps:

1. Call the tool with `dry_run: true` (the default). It returns a plan and an `approval_token`.
2. Call it again with `dry_run: false` and that token.

The token only applies the exact plan that was previewed (same tool and arguments, within 10 minutes, once). On its own it is **not** a human sign-off: the AI receives the token and can make the apply call itself. Two things put a person in the loop:

- **A confirmation prompt.** If your MCP client supports elicitation, the server shows you the plan and asks you to confirm before every apply. Nothing changes unless you tick **Apply this change** and submit; declining cancels the plan. To turn the prompt off (for a client that advertises elicitation but can't show it), set `SNYK_ADMIN_CONFIRM=off` in the server's environment.
- **Your client's tool permissions.** Every tool is labelled read-only, additive, or destructive (MCP annotations), so clients can ask before running the ones that change things. **Don't "always allow" the ✎ tools**, especially in a client without elicitation.

## License

Copyright 2026 Snyk Ltd. Licensed under the [Apache License, Version 2.0](LICENSE).
