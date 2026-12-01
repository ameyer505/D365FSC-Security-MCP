# D365 F&SC Security MCP Server

Companion code for the blog post series **"Using Claude AI to Analyze D365 F&SC Security Data"**.

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server that lets Claude (or any MCP client) answer real security questions about a Dynamics 365 Finance & Supply Chain environment: *who can pay vendors, why is this user on an Enterprise license, which SoD rules are violated today, how different is our copied role from the standard one?*

| Post | Approach | Best For |
|------|----------|----------|
| Part 1 | Manual copy/paste into Claude chat | One-off analysis, no setup |
| Part 2 | Claude API + OData via C# console app | Automated, repeatable queries |
| **Part 3 (this repo)** | **MCP Server + Programmatic Tool Calling** | **Interactive analysis + batch efficiency** |

---

## What's new in v2

| Area | v1 | v2 |
|------|----|----|
| MCP spec | 2025-11-25 (SDK 1.1.0) | **2026-07-28** (SDK 2.4.0): stateless core, tool annotations, structured output with output schemas, titles, prompts, resources, server instructions |
| Runtime | .NET 9 | **.NET 10 (LTS)** |
| Data | `SystemUsers`, `SecurityUserRoles`, `SecurityRoles` | **The nine native security entities** from the *D365 Security Expert* export (users, role associations, roles, sub-roles, duties, privileges, permissions, SoD rules, SoD conflicts) |
| Tools | 4 thin wrappers | **15 task-shaped tools** (access profiles, who-has-access, SoD evaluation, role comparison, license tiers…) |
| Auth | MSAL client secret in `appsettings.json` | **Azure.Identity**: client secret (via user-secrets/env), certificate, Azure CLI, managed identity, or `DefaultAzureCredential` |
| Reliability | Single page, no retries | Server-driven paging, row caps, 429 `Retry-After` handling, token caching, friendly errors |
| Bugs fixed | Two methods named `GetUserRoleAssignments` (tool name collision), `$select` on non-existent fields, double-encoded filters, a new MSAL app per request (no token cache) | 🎉 |

Everything is **read-only**: the server only issues `GET` requests, and every tool is annotated `readOnlyHint: true`.

---

## Solution structure

```
D365ClaudeIntegration.sln
│
├── D365McpServer/
│   ├── Program.cs                       # Host, config precedence, stdio transport, MCP registration
│   ├── appsettings.json                 # Environment URL, auth mode, caching, optional entity-set overrides
│   ├── Configuration/D365Options.cs     # Typed + validated config
│   ├── Auth/D365TokenProvider.cs        # Azure.Identity credential selection + token cache
│   ├── OData/                           # Read-only OData client: paging, retries, error mapping, query builder
│   ├── Security/
│   │   ├── SecurityEntities.cs          # The 9 native entities and how to discover them
│   │   ├── EntitySetResolver.cs         # Maps entities -> OData entity sets (config / candidates / discovery + probe)
│   │   ├── SecurityDataService.cs       # Typed access + caching + role/sub-role graph helpers
│   │   ├── SecurityAnalysisService.cs   # Access profiles, SoD evaluation, who-has-access, role compare, license tiers
│   │   └── AccessLevels.cs              # Permission access levels + license tier ranking
│   ├── Tools/                           # [McpServerTool] definitions
│   ├── Prompts/SecurityPrompts.cs       # Reusable review workflows
│   └── Resources/SecurityResources.cs   # Security-model reference doc
│
├── D365ProgrammaticClient/              # Programmatic tool calling demo (batch user analysis)
└── claude_desktop_config_snippet.json
```

---

## The data: native security entities

These are the same entities in the **"AI Test"** data management project used by the D365 Security Expert work:

| Key | Data entity | Used for |
|-----|-------------|----------|
| Users | `SystemUserEntity` | User accounts, enabled flag, company, account type |
| UserRoleAssociations | `SystemSecurityUserRoleAssociationEntity` | Who has which role, manual vs automatic, enabled vs disabled |
| Roles | `SystemSecurityRoleEntity` | Role catalog incl. **UserLicenseType** and AccessToSensitiveData |
| SubRoles | `SystemSecuritySubRoleEntityV2` | Role-in-role nesting (any depth) |
| RoleDuties | `SystemSecurityRoleDutyEntity` | Duties per role (SoD is evaluated at this level) |
| RolePrivileges | `SystemSecurityPrivilegeEntity` | Privileges per role (large: always filtered) |
| RolePermissions | `SystemSecurityPermissionEntity` | Effective object permissions per role (very large: always filtered) |
| SodRules | `SystemSegregationOfDutiesRuleEntity` | The environment's own SoD rules |
| SodConflicts | `SystemSegregationOfDutiesConflictEntity` | Conflicts D365 logged during assignment |

**Entity-set names are discovered, not hard-coded.** OData entity-set names don't always match DMF entity names, so on first use the server reads the service document (`GET /data/`), tries known candidate names, then keyword matches, and **probes each candidate with `$top=1` to confirm it has the fields we rely on** (so a look-alike entity can't sneak in). Field casing is learned from the probe too (`UserId` vs `UserID` — D365 keeps us humble). If your environment differs, pin the names under `D365:EntitySets` in `appsettings.json`.

Small sets (users, roles, assignments, sub-roles, duties, SoD) are cached for `CacheMinutes` (default 15). Privileges and permissions are always queried server-side with filters.

---

## MCP surface

### Tools

| Tool | What it answers |
|------|-----------------|
| `search_users` | Find a user's exact UserId by name/email/alias |
| `get_user_access_profile` | One-call access review: effective roles (incl. sub-roles), license tier + driving roles, SysAdmin flag, SoD violations, logged conflicts |
| `list_security_roles` | Role catalog with license type, assigned-user counts, sub-role counts |
| `get_role_details` | Parent roles, nested sub-roles, duties (direct + inherited), assignments |
| `get_role_privileges` | Privileges for a role (optionally incl. sub-roles), server-side search |
| `get_role_permissions` | Object-level permissions with a summary by resource type × highest access |
| `compare_roles` | Duty- or privilege-level diff + Jaccard similarity (great for "how far has our copy drifted?") |
| `find_access` | **Who can do X?** for a role, duty, privilege, or securable object (wildcards OK) |
| `list_sod_rules` | The environment's SoD rules |
| `list_sod_conflicts` | What D365 has logged |
| `evaluate_sod` | Live evaluation of assignments against the SoD rules, flagging violations that were never logged |
| `get_license_summary` | Users by highest role-declared license and the roles that push them there |
| `get_server_status` | Connectivity check, entity mappings, cache state, cache reset |
| `discover_entity_sets` | Browse the OData service document |
| `run_odata_query` | Read-only escape hatch for anything else (no absolute URLs, `$batch`, or `$metadata`) |

All tools return **structured content with an output schema**, plus the same JSON as text for older clients.

### Prompts

`user_access_review`, `sod_risk_review`, `license_optimization_review`, `role_design_review` — reusable workflows that tell the model which tools to call and in what order, so reviews come out consistent.

### Resources

`d365security://reference/security-model` — a short primer on the F&SC security model and the entities above.

---

## Setup

### Prerequisites

- .NET 10 SDK
- A D365 F&SC environment (sandbox is fine)
- A Microsoft Entra app registration, added in D365 under **System administration > Setup > Microsoft Entra applications** and mapped to a D365 user
- Claude Desktop (interactive) and/or an Anthropic API key (programmatic client)

> **Least privilege:** map the app to a user with a dedicated *read-only* role that can view the nine entities above — not System administrator. An AI with SysAdmin "just for testing" is how security talks get their best war stories.

### 1. Configure the environment

`D365McpServer/appsettings.json`:

```json
{
  "D365": {
    "ResourceUrl": "https://your-env.sandbox.operations.dynamics.com",
    "TenantId": "your-tenant-id",
    "ClientId": "your-app-registration-client-id",
    "AuthMode": "ClientSecret"
  }
}
```

### 2. Keep the secret out of the file

```bash
cd D365McpServer
dotnet user-secrets set "D365:ClientSecret" "<your-secret>"
```

…or set the `D365__ClientSecret` environment variable (e.g. in the `env` block of the Claude Desktop config). Config precedence is `appsettings.json` → user-secrets → environment variables → command line.

**Auth modes** (`D365:AuthMode`):

| Mode | Use when |
|------|----------|
| `ClientSecret` | Quick start (secret from user-secrets/env) |
| `Certificate` | Anything long-lived. Set `CertificatePath` (+ `CertificatePassword` if needed) |
| `AzureCli` | Local dev as *yourself* after `az login` (D365 security applies to your user) |
| `ManagedIdentity` | Hosted in Azure. Leave `ClientId` blank for system-assigned |
| `Default` | `DefaultAzureCredential` chain |

### 3. Build and publish

```bash
cd D365McpServer
dotnet publish -c Release -o ./publish
```

### 4. Add to Claude Desktop

`%APPDATA%\Claude\claude_desktop_config.json` (Windows) or `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "d365-security": {
      "command": "C:\\path\\to\\D365McpServer\\publish\\D365McpServer.exe",
      "args": [],
      "env": {}
    }
  }
}
```

Restart Claude Desktop. Logs go to stderr and land in `%APPDATA%\Claude\logs\mcp-server-d365-security.log`.

### 5. Smoke test

Ask Claude:

```
Run get_server_status with validate=true, then give me an access profile for SARA.
```

`validate=true` resolves all nine entities up front, so any naming or permission issue shows up immediately (with a hint on how to fix it) instead of halfway through a review.

Then try the good stuff:

```
Who can maintain vendor master data AND process vendor payments? Are any of them violating our SoD rules?
```

```
Which roles are pushing the most users onto Enterprise licenses?
```

```
Compare our FpSecurityConfig role to the standard Accountant role.
```

---

## Programmatic client

`D365ProgrammaticClient` shows the token-saving batch pattern: fetch the tool list once, pre-fetch the (assigned) role catalog once, and register only the tools the batch needs (`get_user_access_profile`, `get_role_details`).

```bash
cd D365ProgrammaticClient
dotnet run
```

Edit `usersToAnalyze` in `Program.cs` and `appsettings.json` (API key, model, server path) first. It still uses the community `Anthropic.SDK` 5.x for continuity with Parts 1 and 2; the official `Anthropic` NuGet package has a different API surface.

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `Invalid D365 configuration` on startup | The message lists exactly which settings are missing/placeholder. |
| `401 Unauthorized` | App isn't registered in D365 *Microsoft Entra applications*, or is mapped to a disabled user. |
| `403 Forbidden` on one entity | The mapped user's role can't view that entity. Add view access for it. |
| `Could not find an OData entity set for …` | Run `discover_entity_sets` (keyword `Security`), confirm the entity is public/OData-enabled, then pin it in `D365:EntitySets`. |
| Results look stale after a role change | `get_server_status` with `clearCache=true`. |
| Something writes to stdout and the client disconnects | Only MCP JSON-RPC may use stdout. All logging is configured for stderr; keep it that way in any extensions. |
| `429` errors | D365 priority-based throttling. The server already retries with `Retry-After`; narrow the query or lower `PageSize`. |

---

## Notes on interpretation

- **System administrator** (`-SYSADMIN-`) has no duty/privilege rows; it bypasses security. Tools call this out explicitly rather than reporting "no access".
- **License types** are what each role declares. That is a role-design signal, not the official entitlement calculation — confirm with the User security governance / license reports before re-licensing anyone.
- **SoD** evaluation uses *your* environment's rules at the duty level, including duties inherited through sub-roles. No rules defined = nothing to evaluate (the tools will say so).
