# Tools

Every tool the Snyk Admin MCP server provides, grouped by the section of the [Snyk API reference](https://docs.snyk.io/developer-tools/snyk-api/reference) whose endpoints it calls, in the reference's order. Tools are listed alphabetically within each section. For setup, see the [README](README.md).

For the permissions each tool needs, see [PERMISSIONS.md](PERMISSIONS.md).

✎ = changes Snyk. These tools preview a plan first and only apply it with the approval token from that preview; see [Changes: dry run, then apply](README.md#changes-dry-run-then-apply).

## General

- Every tool is labelled for MCP clients: read-only for the `list`, `get`, and `search` tools; additive for `snyk_create_organization`, `snyk_create_collection`, and `snyk_add_project_tags`; destructive for the other ✎ tools.
- Requests are throttled to about 90% of Snyk's rate limits and retried on 429.
- Bulk changes aren't atomic: if one item fails, earlier items stay changed. Results list each item or batch.
- Group-scoped tools take a `group_id`; `snyk_list_orgs` shows each org's.
- Page sizes for orgs, projects, members, and collections are 10–100 in steps of 10 (Snyk's rule); for assets, any 10–100.
- Copy, move, and clone refuse the same org as source and target.
- **The Asset and Inventory Assets APIs are separate stores.** IDs differ (Asset: 32 hex characters; Inventory: dashed UUIDs), and neither API accepts the other's. Labels and tags are separate too: a label set in one doesn't show in the other.

## [Apps](https://docs.snyk.io/developer-tools/snyk-api/reference/apps)

| Tool | What it does |
|------|--------------|
| `snyk_list_app_installs` | List the Snyk Apps installed in an org or group (e.g. Jira, Bitbucket Cloud), with install dates. |

## [Asset](https://docs.snyk.io/developer-tools/snyk-api/reference/asset)

Early Access. Group scope; repositories, images, packages.

| Tool | What it does |
|------|--------------|
| `snyk_get_asset` | Get every attribute of one asset. |
| `snyk_list_asset_projects` | List an asset's projects. |
| `snyk_list_related_assets` | List an asset's related assets, e.g. the images built from a repository. |
| `snyk_search_assets` | Search assets with attribute filters; one line per asset with class, labels, issues, and coverage gaps. |
| `snyk_update_assets` ✎ | Set class, add or remove labels and tags (one request per asset; the dry run checks each ID and type). |

- Use these tools for packages and for an asset's related projects or assets. Their IDs don't work with the Inventory Assets tools.
- Labels are plain strings; tags are key/value pairs. Snyk copies each detected language into an asset's labels, so labels matching its languages are automatic.

## [Audit Logs](https://docs.snyk.io/developer-tools/snyk-api/reference/audit-logs)

| Tool | What it does |
|------|--------------|
| `snyk_search_audit_logs` | Search org or group audit logs by time, user, project, event; one line per entry. |

- 20 entries per page by default (up to 100). Each entry's details, such as a setting's before and after values, are left out unless `include_content` is true.
- Leaves out `api.access` events unless you ask for them in `events`.

## [Collection](https://docs.snyk.io/developer-tools/snyk-api/reference/collection)

Org scope.

| Tool | What it does |
|------|--------------|
| `snyk_create_collection` ✎ | Create a collection, optionally with projects. |
| `snyk_list_collection_projects` | List a collection's projects. |
| `snyk_list_collections` | List an org's collections with project and issue counts. |
| `snyk_update_collection` ✎ | Rename a collection; add or remove projects. |

- There is no group-level endpoint; covering a group means one call per org. A collection's projects must be in its org.
- Snyk generates one collection per imported repo (`is_generated`); filter with `is_generated: false` to see only people-made ones.
- The API silently ignores unknown project IDs and projects from other orgs, so the tools re-read the collection after a change and report `not_added` / `not_removed`.
- Collection project lists have IDs and issue counts but no names; use `snyk_list_projects` for names. A collection ID that doesn't exist is an error, not an empty list.

## [Groups](https://docs.snyk.io/developer-tools/snyk-api/reference/groups)

| Tool | What it does |
|------|--------------|
| `snyk_list_user_access` | Show everywhere one person has access in a group: their group role and every org membership, with role and date added. |

- Look the person up by `user_id` or `email`. An email is an exact match, ignoring case: the tool checks the group's memberships, then its orgs' members, up to 500 orgs.
- Org names come from each org, since Snyk's membership list gives the org's slug instead.
- Read-only. This server doesn't wrap the endpoints that add, change, or remove memberships.

## [Ignores (v1)](https://docs.snyk.io/developer-tools/snyk-api/reference/ignores-v1)

Open Source ignores, stored per project. Org scope.

| Tool | What it does |
|------|--------------|
| `snyk_create_open_source_ignores` ✎ | Ignore Open Source issues in named projects: project and issue pairs, or one issue in several projects. Only adds ignores. |
| `snyk_list_open_source_ignores` | List the ignores on up to 25 projects: type, expiry, who made each and when, where, the reason, and the batch it came from. |
| `snyk_undo_ignore_batch` ✎ | Undo a batch of ignores this server made, Open Source or Snyk Code: only the ones its token made that nobody has changed since. |

- `snyk_create_open_source_ignores` only adds. It never replaces or removes an ignore, and it skips issues that are already ignored, including by a `.snyk` file or a security policy. The dry run checks that each issue is open in its project. Up to 50 ignores in up to 25 projects per call. It refuses Snyk Code, container, and IaC projects.
- Both create tools require `ignore_type`, a `reason` (at least 10 characters), and either `expires`, at most 365 days ahead, or `permanent: true` (not-vulnerable or wont-fix only). They're labelled destructive because ignores hide findings.
- `until_fix_available` (on by default for temporary-ignore) means the ignore applies only while no upgrade or patch exists. If an issue already has one, that ignore wouldn't take effect, so the dry run stops and asks you to choose: pass `until_fix_available: false` to ignore it until the expiry date anyway, or leave it out and apply the fix.
- Each Open Source ignore covers all dependency paths, is made as the token's user or service account (the dry run names it), and has `[via snyk-admin-mcp, batch os-…]` at the end of its reason. The result gives the batch ID and the project IDs to undo it.
- Undo is for one batch. It removes an Open Source issue's ignore only when that ignore is the only one on the issue, came from the batch, and was made by the same identity: Snyk's delete takes no ignore ID and removes every ignore on the issue. It removes Snyk Code ignores one by one, skipping any that someone edited: each ignore's name carries a fingerprint of its type, reason, expiry, and finding, so approving or rejecting it doesn't count as an edit. Everything it won't remove is listed with the reason. Pass `issue_ids` or `ignore_ids` to undo part of a batch.
- Snyk Code ignores made by 2.2.0 or 2.2.1 have no fingerprint, so undo uses Snyk's review history (Early Access) to tell a review from an edit. If the history doesn't show the review, it skips an ignore that was approved or rejected since it was made, unless you pass `include_reviewed: true`.
- `snyk_list_open_source_ignores` doesn't show ignores from `.snyk` files or security policies. For Snyk Code ignores, use `snyk_list_code_ignores`.

## [Integrations (v1)](https://docs.snyk.io/developer-tools/snyk-api/reference/integrations-v1)

| Tool | What it does |
|------|--------------|
| `snyk_clone_integration` ✎ | Clone an integration, with credentials, to another org (not CLI). |
| `snyk_list_integration_settings` | Show one integration type's pull request check settings in several orgs, plus its automatic PR settings. |
| `snyk_list_integrations` | List an org's integrations. |
| `snyk_update_integration_settings` ✎ | Set one integration type's pull request check settings (Open Source, Code, Secrets) in many orgs. |

- Projects imported from a repo inherit their pull request checks from the integration, so `snyk_update_integration_settings` is how to change PR checks for many projects at once. It changes only the settings you pass, skips orgs already set or without that integration, and reads each org's settings back after applying. It doesn't change the automatic fix and upgrade PR settings, since those make Snyk open pull requests.
- If the target org already has an integration of that type, the clone writes into it, replacing its settings and credentials, rather than adding a second one. The dry run warns when that will happen.

## [Inventory Assets](https://docs.snyk.io/developer-tools/snyk-api/reference/inventory-assets)

Early Access. Org or group scope; repositories, images, SBOMs.

| Tool | What it does |
|------|--------------|
| `snyk_get_inventory_asset_counts` | Count assets by one field, e.g. `visibility` or `class`. |
| `snyk_list_inventory_assets` | List or filter assets (RSQL), with the total count. |
| `snyk_list_inventory_fields` | Fields you can filter or group by, or suggested values for one. |
| `snyk_update_inventory_assets` ✎ | Set class, add or remove labels and tags, 100 assets per request. |

- Use these tools for org scope, RSQL filters, counts, and labelling many assets in fewer requests. Their IDs don't work with the Asset tools; `snyk_update_inventory_assets` rejects Asset IDs, naming the tool that takes them.
- Updates are all-or-nothing per 100-asset request. The dry run checks every ID exists first, and the tool only adds or removes labels and tags, never replaces them all.

## [Invites](https://docs.snyk.io/developer-tools/snyk-api/reference/invites)

| Tool | What it does |
|------|--------------|
| `snyk_list_invites` | List invites to orgs that haven't been accepted: email, the role they'll get, and the org. Up to 25 orgs by ID, or a group's orgs 100 per call. |

- An org whose invites can't be read is listed separately; the others are still checked.
- Read-only. This server doesn't wrap the endpoints that send or revoke invites.

## [Issues](https://docs.snyk.io/developer-tools/snyk-api/reference/issues)

| Tool | What it does |
|------|--------------|
| `snyk_list_issues` | List an org's or a project's issues: severity, title, package or file and line, whether a fix is available, and the ID to pass when ignoring each one. |

- The ID to ignore is the Snyk ID for Open Source issues (`SNYK-JS-QS-10019`, or `snyk:lic:npm:…` for a license issue), and the repository-level finding ID for Snyk Code.
- Its "ignored" flag can lag: an issue ignored a moment ago may still show as not ignored. `snyk_list_open_source_ignores` and `snyk_list_code_ignores` show ignores straight away.

## [Organizations (v1)](https://docs.snyk.io/developer-tools/snyk-api/reference/organizations-v1)

| Tool | What it does |
|------|--------------|
| `snyk_compare_org_settings` | Compare orgs with a baseline org and show which settings differ, with the IDs of the orgs that differ. |
| `snyk_copy_org_settings` ✎ | Copy Requesting Access, ignore, notification, SAST, Open Source language, Secrets, and IaC settings to another org, or to up to 25 orgs at once. |
| `snyk_create_organization` ✎ | Create an org, optionally copying settings from a template org. |
| `snyk_list_org_settings` | List the Requesting Access and ignore settings of many orgs or a whole group, grouped by identical settings. |
| `snyk_update_org_settings` ✎ | Set Requesting Access and the ignore settings, such as ignore sources, in up to 100 orgs. |

- `snyk_list_org_settings` and `snyk_update_org_settings` cover the settings on an org's Settings → General page: Requesting Access, and the ignore settings (ignore sources, reason required, approval workflow, auto-approve). With ignore sources set to `app_and_api_only`, only ignores made in the Snyk app or API count: issues ignored with the Snyk CLI or a `.snyk` file show as open again (Snyk Code isn't affected). The dry run warns about this.
- Snyk's API switches Requesting Access on when a settings update leaves it out. So `snyk_update_org_settings` reads each org's Requesting Access again just before writing and sends it back unchanged, unless you're setting it. After writing, it checks Snyk saved every value.
- `snyk_list_org_settings` reads up to 100 org IDs, or up to 500 orgs of a group.
- `snyk_compare_org_settings` compares the areas `snyk_copy_org_settings` copies: Requesting Access and ignore settings, Snyk Code and Snyk Secrets on or off, notification settings, IaC custom rules, and Open Source language settings. Pass `areas` to compare fewer. It takes up to 100 org IDs, or a group's orgs 100 per call (with `starting_after` for the next 100). It lists each setting that differs, the baseline's value, and which orgs have which value, then ends with the IDs of every org that differs, ready to pass to `snyk_copy_org_settings` as `target_org_ids`.
- With `target_org_ids`, `snyk_copy_org_settings` reads the source once, then plans and applies each target separately, with one dry run, one approval, and one confirmation prompt for all of them. The dry run starts with the warnings (a product turning off, CLI and `.snyk` ignores no longer counting), then lists only what changes in each org. If some orgs fail, the result names them and shows their steps.

- The `snyk_copy_org_settings` dry run shows the target's Snyk Code and Snyk Secrets state before and after, and warns if the copy would turn either one off. It also lists each notification setting that would change (the org's default alerts, such as the severity that triggers new-issue emails).
- The copy includes the org's V1 settings from Settings → General: Requesting Access, and the ignore settings (ignore sources, reason required, approval workflow, auto-approve). The dry run lists each one that would change. If the target would count only ignores made in the Snyk app or API, it warns that issues ignored with the Snyk CLI or a `.snyk` file show as open again there (Snyk Code isn't affected). After applying, the tool checks Snyk saved every value it sent.
- `snyk_copy_org_settings` also uses the [SastSettings](https://docs.snyk.io/developer-tools/snyk-api/reference/sastsettings), [LanguagesSettings](https://docs.snyk.io/developer-tools/snyk-api/reference/languagessettings), [SecretsSettings](https://docs.snyk.io/developer-tools/snyk-api/reference/secretssettings), and [IacSettings](https://docs.snyk.io/developer-tools/snyk-api/reference/iacsettings) APIs. It applies each part separately and reports each one. If the source org's Secrets or IaC settings can't be read (usually because it doesn't have that product), that part is skipped.
- IaC settings are the custom rules bundle `snyk iac test` pulls. If the source org inherits them from its group, the target is set to inherit from its own group, which may use a different bundle; if that group has none, this part is skipped. Otherwise the source's own registry, tag, and on/off are copied, so the target stops inheriting. The dry run shows the target's IaC settings before and after.

## [Orgs](https://docs.snyk.io/developer-tools/snyk-api/reference/orgs)

| Tool | What it does |
|------|--------------|
| `snyk_list_members` | List an org's or group's members and roles; filter by email, username, or role. For one person across every org in a group, use `snyk_list_user_access`. |
| `snyk_list_orgs` | List orgs; filter by group, name, slug, personal. |

- `snyk_list_members` with `group_id` uses the [Groups](https://docs.snyk.io/developer-tools/snyk-api/reference/groups) memberships endpoint. It lists group-level memberships (such as Group Admin), not each org's members.

## [Policies](https://docs.snyk.io/developer-tools/snyk-api/reference/policies)

Snyk Code consistent ignores. Org scope; the org needs "Ignores across the repository for Snyk Code" turned on. Snyk's API stores each one through this Policies API as an "ignore policy". These aren't the Policy Manager's security and license policies.

| Tool | What it does |
|------|--------------|
| `snyk_copy_code_ignores` ✎ | Copy an org's Snyk Code ignores to another org, all in effect or chosen ones. |
| `snyk_create_code_ignores` ✎ | Ignore Snyk Code findings across their repository, one ignore per finding. Only adds ignores. |
| `snyk_list_code_ignores` | List an org's Snyk Code ignores: type, expiry, review state, the finding each ignores, who and why. |

- Each ignore covers one Snyk Code finding across a repository, matched by the finding's repository-level ID, so a copy only hides that finding where the target org scans the same repository.
- The copy skips rejected and expired ignores, pending ones unless `include_pending`, and findings the target org already has an active or pending ignore for (an expired or rejected one there doesn't count). With `include_pending`, the dry run warns that those ignores may take effect in the target straight away. It's labelled destructive because ignores hide findings.
- `snyk_create_code_ignores` checks that each finding is an open Snyk Code issue in the org and skips findings that already have an ignore in effect or pending. It reads the org's open Snyk Code issues only until it has found every finding you named; in a very large org, pass `project_ids` to look only in those projects. It has the same required fields and limits as `snyk_create_open_source_ignores`. Each ignore's name starts with `snyk-admin-mcp code-… #fingerprint:`, so `snyk_undo_ignore_batch` can find it and tell whether it was edited.
- With the org's ignore approval workflow on (and auto-approve off), new Snyk Code ignores start as pending review and take effect once approved; the dry run and the result say so. Snyk's workflow covers Snyk Code and Snyk Secrets, not Open Source, so Open Source ignores take effect straight away, and in such an org the Open Source dry run warns about it. Undo can remove a Snyk Code ignore whether it's pending, approved, or rejected.
- Copied ignores are created as the API token's user; the target org's ignore approval settings may put them in review. Retest the target's Snyk Code projects for them to show.
- A copy creates one ignore at a time and stops early if the same error repeats three times in a row, for example when the target org doesn't have consistent ignores on or the token can't create ignores there. To finish an interrupted copy, run it again: the dry run skips ignores the target already has. For a large copy, the dry run and result list the first 25 ignores and count the rest, with failures grouped by error.

## [Projects (v1)](https://docs.snyk.io/developer-tools/snyk-api/reference/projects-v1)

| Tool | What it does |
|------|--------------|
| `snyk_add_project_tags` ✎ | Add tags to many projects. |
| `snyk_list_project_settings` | Show projects' pull request check settings, and whether each inherits them from its integration. |
| `snyk_move_projects` ✎ | Move projects to another org. |
| `snyk_remove_project_tags` ✎ | Remove tags, by key, from many projects. |

- The dry runs check every project ID is in the org first, and stop if one isn't.
- Projects imported from a repo inherit their pull request check settings from the integration (`pullRequestInheritance: "integration"`); CLI projects have none. Snyk's V1 API accepts writes to these project settings but doesn't apply them, so change them on the integration with `snyk_update_integration_settings`.
- Project tags are not asset labels.
- `snyk_move_projects` needs group admin. Moving across groups needs a personal API key, not a service account key.

## [Projects](https://docs.snyk.io/developer-tools/snyk-api/reference/projects)

| Tool | What it does |
|------|--------------|
| `snyk_list_projects` | List an org's projects, 100 per page; filter by name or prefix, tags, origin, type, branch, or attributes; or just count them. |
| `snyk_update_projects` ✎ | Set business criticality, environment, lifecycle, test frequency, or owner on many projects. |

- `snyk_update_projects` replaces each attribute list you pass (`[]` clears it) and keeps the ones you leave out. It doesn't change tags; use the tag tools. Owners are user IDs from `snyk_list_members`. The dry run checks every project ID is in the org first.

## [ServiceAccounts](https://docs.snyk.io/developer-tools/snyk-api/reference/serviceaccounts)

| Tool | What it does |
|------|--------------|
| `snyk_list_service_accounts` | List an org's or group's service accounts: how each authenticates, its role, and when it was created. |

- Never returns API keys, tokens, or secrets. Flags accounts that use a long-lived API key rather than OAuth.

## [Universal Broker](https://docs.snyk.io/developer-tools/snyk-api/reference/universal-broker)

| Tool | What it does |
|------|--------------|
| `snyk_list_broker_connections` | List the Broker connections an org uses, with their type and deployment. |
