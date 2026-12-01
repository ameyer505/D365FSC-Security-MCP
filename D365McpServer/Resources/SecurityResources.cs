using System.ComponentModel;
using System.Text;
using D365McpServer.Security;
using ModelContextProtocol.Server;

namespace D365McpServer.Resources;

/// <summary>Static reference material the model (or user) can attach as context.</summary>
[McpServerResourceType]
public sealed class SecurityResources
{
    [McpServerResource(UriTemplate = "d365security://reference/security-model", Name = "D365 F&SC security model reference",
        Title = "D365 F&SC security model", MimeType = "text/markdown")]
    [Description("How D365 F&SC security fits together and which native data entities this server reads.")]
    public static string SecurityModel()
    {
        var sb = new StringBuilder();
        sb.AppendLine("# D365 Finance & Supply Chain security model");
        sb.AppendLine();
        sb.AppendLine("**Users → Roles → (Sub-roles) → Duties → Privileges → Permissions on securable objects.**");
        sb.AppendLine();
        sb.AppendLine("- **Roles** are assigned to users (manually or by automatic assignment rules). Roles can contain other roles (sub-roles), nested to any depth.");
        sb.AppendLine("- **Duties** group privileges into a business task (e.g. *Maintain vendor master*). SoD rules are defined at duty level.");
        sb.AppendLine("- **Privileges** grant permissions on entry points (menu items, services) and tables/fields/data entities.");
        sb.AppendLine("- **Permissions** are the access levels on each securable object: Read, Update, Create, Correct, Delete, and Invoke.");
        sb.AppendLine("  Each is **Unset** (0: no opinion; a grant elsewhere is honoured), **Grant** (1), or **Deny** (2: overrides grants from every other role).");
        sb.AppendLine("- **Data entities** have separate permissions per channel: `1$NAME` = Data services (OData), `2$NAME` = Data management (DMF), so a role can allow DMF import but block OData, or the reverse.");
        sb.AppendLine("- **System administrator (`-SYSADMIN-`)** bypasses all of the above and has no duty/privilege rows.");
        sb.AppendLine("- **Role identifiers** are AOT names for code-deployed roles and GUIDs for roles created/copied in the Security configuration form.");
        sb.AppendLine("- **License type** on a role is the license the role's entry points require (role-declared). Official entitlement uses the license reports.");
        sb.AppendLine();
        sb.AppendLine("## Native entities used by this server");
        sb.AppendLine();
        sb.AppendLine("| Key | Data entity | Description |");
        sb.AppendLine("|---|---|---|");
        foreach (var e in SecurityEntities.All)
            sb.AppendLine($"| {e.Key} | `{e.DmfEntityName}` ({e.DisplayName}) | {e.Description} |");
        sb.AppendLine();
        sb.AppendLine("## Tips");
        sb.AppendLine("- Small entities (users, roles, assignments, sub-roles, role duties, SoD) are cached; privileges and permissions are always filtered server-side.");
        sb.AppendLine("- In OData `$filter`, D365 treats `*` inside an `eq` string literal as a wildcard (`ResourceName eq 'Vend*'`).");
        sb.AppendLine("- The integration user needs view access to these entities only. Use a dedicated read-only role; never System administrator.");
        return sb.ToString();
    }
}
