---
name: fieldward
description: Deploy, provision, and operate Fieldward — an open-source, self-hosted field safety inspection, corrective action (CAPA), and compliance platform (ISO 45001, OSHA 1910, LOTO, HACCP, EU BHP) via Docker, REST/OpenAPI, or native MCP.
---

# Fieldward Agent Skill

Use this skill when the user wants to:
1. Deploy a self-hosted safety inspection / SafetyCulture (iAuditor) alternative on a server or locally.
2. Connect an AI agent to an existing Fieldward instance over MCP (`POST /api/mcp` or `mcp/index.mjs`).
3. Convert a safety SOP, PDF manual, or spreadsheet into a reusable Fieldward inspection checklist.
4. Audit overdue corrective actions (CAPAs), inspect compliance scores, or verify the SHA-256 tamper-evident audit chain.

---

## 1. Deploy Fieldward Autonomously (Single Container, SQLite)

1. Generate strong secrets (`>= 32` chars) and persist them so `ENCRYPTION_KEY` is never rotated accidentally:
   ```bash
   JWT_SECRET="$(openssl rand -hex 32)"
   ENCRYPTION_KEY="$(openssl rand -hex 32)"
   ```
2. Launch the multi-arch GHCR image (`linux/amd64`, `linux/arm64`):
   ```bash
   docker run -d --name fieldward --restart unless-stopped -p 8787:8787 \
     -e JWT_SECRET="$JWT_SECRET" \
     -e ENCRYPTION_KEY="$ENCRYPTION_KEY" \
     -e PUBLIC_ORIGIN="https://<your-domain>" \
     -e TRUST_PROXY=1 \
     -v fieldward_data:/data \
     ghcr.io/jawojcikad/fieldward:latest
   ```
3. Verify readiness (`200` with `"ready": true`):
   ```bash
   curl -fsS http://127.0.0.1:8787/api/ready
   ```
4. For multi-node / multi-tenant deployments (PostgreSQL 16 + Redis 7 + dedicated worker), deploy with `docker-compose.yml` from `https://github.com/jawojcikad/fieldward`.

---

## 2. Headless Initial Provisioning (No UI Clicks Needed)

On a fresh deployment (0 users), bootstrap the first administrator and seed standards checklists directly via HTTP:

1. `POST /api/auth/bootstrap` with `{"name":"...","email":"...","password":"..."}` (store the returned session cookie).
2. Install standards templates via `POST /api/templates/library/<slug>/install`:
   - `iso-45001`, `osha-1910`, `forklift-daily`, `loto-audit`, `fire-safety`, `warehouse-racking`, `scaffolding-height`, `haccp-hygiene`, `electrical-pat`, `bhp-workplace-pl`.
3. Create sites via `POST /api/sites` (`{"name":"Main Warehouse","code":"WH-01"}`).
4. Mint a least-privilege API token via `POST /api/tokens` for ongoing MCP access.

---

## 3. Connect Over MCP (Native Streamable HTTP or stdio Bridge)

Fieldward exposes a **native Streamable HTTP MCP server at `POST /api/mcp`** authenticated with a scoped `Authorization: Bearer fw_pat_...` token (and optional `X-Org-Slug: <slug>` header for multi-tenant setups).

- **HTTP MCP client config**:
  ```json
  {
    "mcpServers": {
      "fieldward": {
        "url": "https://<your-domain>/api/mcp",
        "headers": { "Authorization": "Bearer fw_pat_..." }
      }
    }
  }
  ```
- **Local stdio MCP bridge** (zero dependencies, `node >= 20`):
  Run `node mcp/index.mjs` with `FIELDWARD_URL`, `FIELDWARD_TOKEN`, and optional `FIELDWARD_ORG`.

Recommended least-privilege token scopes:
- Read-only safety briefings & audit verification: `["report:read", "site:read", "inspection:read", "issue:read", "audit:read", "template:read"]`
- Checklist authoring & CAPA creation: add `"template:manage"`, `"issue:create"`.

---

## 4. Common Operational Workflows

### Turn an SOP, PDF, or Spreadsheet into a Live Checklist
1. Extract sections and checks from the user's document.
2. Format as CSV with header:
   `section,prompt,type,required,critical,weight,guidance,options,pass_options,min_pass,max_value`
   Supported `type` values: `yesno`, `rating`, `choice`, `number`, `text`, `date`, `photo`, `signature`.
   Pipe-separate `options` and `pass_options` (e.g. `Green|Amber|Red` and `Green`).
3. Call MCP tool `fieldward_import_csv_template` (or `POST /api/templates/import/csv`).

### Weekly Safety & Compliance Briefing
1. Call `fieldward_dashboard_summary` for KPIs, compliance trend, and site stats.
2. Call `fieldward_list_issues` with `{"overdue": true}` and `{"severity": "critical", "status": "open_group"}`.
3. Call `fieldward_verify_audit_chain` to confirm `"ok": true` (zero audit-log tampering).
4. Summarize overdue critical CAPAs, lowest-compliance sites, and audit integrity status.
