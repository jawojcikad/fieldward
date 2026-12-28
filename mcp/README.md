# `@fieldward/mcp` — Fieldward Model Context Protocol Bridge

Connect Claude Desktop, Claude Code, Cursor, Antigravity, Codex, or any MCP-compatible agent to a live **Fieldward** instance.

Fieldward speaks **Streamable HTTP MCP natively at `POST /api/mcp`**, and this package provides a zero-dependency **stdio bridge** for clients that spawn local MCP processes.

## Direct HTTP MCP (Recommended for HTTP-capable clients)

```json
{
  "mcpServers": {
    "fieldward": {
      "url": "https://safety.example.com/api/mcp",
      "headers": {
        "Authorization": "Bearer fw_pat_your_scoped_token"
      }
    }
  }
}
```

## Local stdio MCP Bridge

```json
{
  "mcpServers": {
    "fieldward": {
      "command": "node",
      "args": ["/path/to/fieldward/mcp/index.mjs"],
      "env": {
        "FIELDWARD_URL": "https://safety.example.com",
        "FIELDWARD_TOKEN": "fw_pat_your_scoped_token",
        "FIELDWARD_ORG": "default"
      }
    }
  }
}
```

## Scoped Tools Exposed

Tools are filtered automatically by the caller's token scopes (`fw_pat_*`):

| Tool | Required Scope | Purpose |
| :--- | :--- | :--- |
| `fieldward_dashboard_summary` | `report:read` | Live safety KPIs, overdue counts, 14-day compliance trend |
| `fieldward_list_sites` | `site:read` | List facility sites with compliance & open-action stats |
| `fieldward_list_inspections` | `inspection:read` | Query inspections by status, site, or critical failures |
| `fieldward_get_inspection` | `inspection:read` | Full report, answers, CAPAs, and SHA-256 evidence seal |
| `fieldward_list_issues` | `issue:read` | Filter corrective actions by status, severity, or overdue |
| `fieldward_create_issue` | `issue:create` | Raise a corrective action (audited + live SSE + webhooks) |
| `fieldward_list_template_library` | `template:read` | Browse 10 built-in ISO 45001, OSHA, LOTO, HACCP & BHP checklists |
| `fieldward_install_library_template` | `template:manage` | Install a library checklist into the instance |
| `fieldward_import_csv_template` | `template:manage` | Convert CSV text into a reusable inspection checklist |
| `fieldward_verify_audit_chain` | `audit:read` | Cryptographically verify the SHA-256 audit hash chain |
