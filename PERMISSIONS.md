# Permissions

snyk-admin-mcp calls the Snyk API with the token you configure. The token requires the following permissions for each tool.

Organization permissions apply in the Organization the tool works on. Group permissions apply in its Group. Tools that accept either `org_id` or `group_id` require the permissions for the scope you use.

| Tool | Type | Organization | Group |
|------|------|--------------|-------|
| `snyk_add_project_tags` | Write | View Project, Edit Project Tags | |
| `snyk_clone_integration` | Write | View Integrations, Edit Integrations, Edit Organization | |
| `snyk_compare_org_settings` | Read | View Organization | |
| `snyk_copy_code_ignores` | Write | View Ignores, Create Ignores | |
| `snyk_copy_org_settings` | Write | Edit Organization | |
| `snyk_create_code_ignores` | Write | View Project, View Project History, View Ignores, Create Ignores | |
| `snyk_create_collection` | Write | View Collections, View Project, View Project History, Create Collections | |
| `snyk_create_open_source_ignores` | Write | View Project, View Project History, View Ignores, Create Ignores | |
| `snyk_create_organization` | Write | | Add Organizations, View Groups |
| `snyk_get_asset` | Read | | View Groups |
| `snyk_get_inventory_asset_counts` | Read | View Organization | View Groups |
| `snyk_list_app_installs` | Read | View Apps | View Apps |
| `snyk_list_asset_projects` | Read | | View Groups |
| `snyk_list_broker_connections` | Read | View Organization | |
| `snyk_list_code_ignores` | Read | View Ignores | |
| `snyk_list_collection_projects` | Read | View Collections, View Project, View Project History | |
| `snyk_list_collections` | Read | View Collections, View Project History | |
| `snyk_list_integration_settings` | Read | View Integrations | |
| `snyk_list_integrations` | Read | View Integrations | |
| `snyk_list_inventory_assets` | Read | View Organization | View Groups |
| `snyk_list_inventory_fields` | Read | View Organization | View Groups |
| `snyk_list_invites` | Read | View Users | |
| `snyk_list_issues` | Read | View Project, View Project History | |
| `snyk_list_members` | Read | View Organization Memberships | View Group Memberships |
| `snyk_list_open_source_ignores` | Read | View Project, View Ignores | |
| `snyk_list_org_settings` | Read | View Organization | |
| `snyk_list_orgs` | Read | None | None |
| `snyk_list_project_settings` | Read | View Project | |
| `snyk_list_projects` | Read | View Project | |
| `snyk_list_related_assets` | Read | | View Groups |
| `snyk_list_service_accounts` | Read | View service accounts | View service accounts |
| `snyk_list_user_access` | Read | | View Group Memberships, View Organizations |
| `snyk_move_projects` | Write | View Project, Move Project, Add Project | |
| `snyk_remove_project_tags` | Write | View Project, Edit Project Tags | |
| `snyk_search_assets` | Read | | View Groups |
| `snyk_search_audit_logs` | Read | View Audit Logs | View audit logs |
| `snyk_undo_ignore_batch` | Write | View Project, View Ignores, Remove Ignores | |
| `snyk_update_assets` | Write | | View Groups, Edit Group details |
| `snyk_update_collection` | Write | View Collections, View Project, View Project History, Edit Collections | |
| `snyk_update_integration_settings` | Write | View Integrations, Edit Integrations, Edit Organization | |
| `snyk_update_inventory_assets` | Write | Edit Organization | View Groups, Edit Group details |
| `snyk_update_org_settings` | Write | Edit Organization | |
| `snyk_update_projects` | Write | View Project, Edit Project | |
