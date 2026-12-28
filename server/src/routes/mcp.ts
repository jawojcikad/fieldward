import { Hono } from 'hono'
import type { Context } from 'hono'
import { env } from '../env'
import { rateLimit } from '../middleware/rate-limit'
import { requireAuth } from '../middleware/tenancy'
import type { Permission } from '../lib/permissions'
import type { AppEnv } from '../types'

const MAX_MCP_BATCH = 20
const mcpLimiter = rateLimit({ scope: 'mcp', windowMs: 60_000, max: 120 })

/**
 * Native Streamable HTTP Model Context Protocol (MCP) server (`POST /api/mcp`).
 *
 * Design principles:
 *  - Zero external runtime dependencies (JSON-RPC 2.0 over HTTP).
 *  - Every tool call dispatches through the same Hono app with the caller's exact
 *    credentials (`Authorization` / `Cookie` / `X-Org-Slug`), so RBAC permissions,
 *    tenant isolation, Zod validation, audit logging, SSE, and webhooks are never
 *    duplicated or bypassed.
 *  - `tools/list` dynamically filters tools to the caller's granted permissions.
 */

interface JsonRpcRequest {
  jsonrpc: '2.0'
  id?: string | number | null
  method: string
  params?: Record<string, unknown>
}

interface JsonRpcResponse {
  jsonrpc: '2.0'
  id: string | number | null
  result?: unknown
  error?: { code: number; message: string; data?: unknown }
}

interface McpTool {
  name: string
  description: string
  permission: Permission
  inputSchema: Record<string, unknown>
  buildRequest: (args: Record<string, unknown>) => {
    method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE'
    path: string
    body?: Record<string, unknown>
  }
}

interface McpResource {
  uri: string
  name: string
  description: string
  mimeType: string
  permission?: Permission
  path: string
}

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-03-26', '2024-11-05'] as const

const qs = (params: Record<string, unknown>): string => {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') {
      search.set(key, String(value))
    }
  }
  const encoded = search.toString()
  return encoded ? `?${encoded}` : ''
}

const str = (args: Record<string, unknown>, key: string): string => {
  const value = args[key]
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`Missing required string argument "${key}"`)
  }
  return value.trim()
}

export const MCP_TOOLS: readonly McpTool[] = [
  {
    name: 'fieldward_dashboard_summary',
    description:
      'Get current safety KPIs, open/overdue/critical corrective action counts, 14-day compliance trend, and per-site breakdown for this instance.',
    permission: 'report:read',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    buildRequest: () => ({ method: 'GET', path: '/api/dashboard' }),
  },
  {
    name: 'fieldward_list_sites',
    description: 'List facility sites in the current instance along with inspection counts, open actions, and average compliance.',
    permission: 'site:read',
    inputSchema: {
      type: 'object',
      properties: {
        q: { type: 'string', description: 'Optional search filter on site name or code' },
        includeArchived: { type: 'boolean', description: 'Include archived sites (default false)' },
      },
      additionalProperties: false,
    },
    buildRequest: (args) => ({
      method: 'GET',
      path: `/api/sites${qs({ q: args.q, includeArchived: args.includeArchived ? '1' : undefined })}`,
    }),
  },
  {
    name: 'fieldward_list_inspections',
    description: 'List safety inspections with optional status, site, critical-failure, and search filters.',
    permission: 'inspection:read',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: ['draft', 'in_progress', 'submitted', 'closed'] },
        siteId: { type: 'string' },
        failed: { type: 'boolean', description: 'When true, return only inspections with critical failures' },
        q: { type: 'string' },
        page: { type: 'integer', minimum: 1 },
        pageSize: { type: 'integer', minimum: 1, maximum: 100 },
      },
      additionalProperties: false,
    },
    buildRequest: (args) => ({
      method: 'GET',
      path: `/api/inspections${qs({
        status: args.status,
        siteId: args.siteId,
        failed: args.failed ? '1' : undefined,
        q: args.q,
        page: args.page,
        pageSize: args.pageSize ?? 25,
      })}`,
    }),
  },
  {
    name: 'fieldward_get_inspection',
    description:
      'Fetch a full inspection report including its frozen checklist snapshot, recorded answers, raised corrective actions, and SHA-256 cryptographic evidence seal.',
    permission: 'inspection:read',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Inspection ID (e.g. ins_...)' } },
      required: ['id'],
      additionalProperties: false,
    },
    buildRequest: (args) => ({ method: 'GET', path: `/api/inspections/${encodeURIComponent(str(args, 'id'))}` }),
  },
  {
    name: 'fieldward_list_issues',
    description: 'List corrective actions (CAPAs) filtered by status, severity, overdue flag, site, or search query.',
    permission: 'issue:read',
    inputSchema: {
      type: 'object',
      properties: {
        status: {
          type: 'string',
          enum: ['open_group', 'open', 'in_progress', 'blocked', 'resolved', 'closed', 'not_required'],
        },
        severity: { type: 'string', enum: ['low', 'medium', 'high', 'critical'] },
        overdue: { type: 'boolean', description: 'When true, return only overdue open actions' },
        siteId: { type: 'string' },
        q: { type: 'string' },
        page: { type: 'integer', minimum: 1 },
        pageSize: { type: 'integer', minimum: 1, maximum: 100 },
      },
      additionalProperties: false,
    },
    buildRequest: (args) => ({
      method: 'GET',
      path: `/api/issues${qs({
        status: args.status,
        severity: args.severity,
        overdue: args.overdue ? '1' : undefined,
        siteId: args.siteId,
        q: args.q,
        page: args.page,
        pageSize: args.pageSize ?? 25,
      })}`,
    }),
  },
  {
    name: 'fieldward_create_issue',
    description: 'Raise a new corrective action (CAPA) on a site, recording it in the tamper-evident audit log.',
    permission: 'issue:create',
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string', minLength: 3, maxLength: 200 },
        siteId: { type: 'string', description: 'Target site ID in this instance' },
        severity: { type: 'string', enum: ['low', 'medium', 'high', 'critical'], default: 'medium' },
        description: { type: 'string', maxLength: 4000 },
        immediateAction: { type: 'string', maxLength: 2000 },
        dueDate: { type: 'string', description: 'Optional ISO-8601 due date' },
      },
      required: ['title', 'siteId'],
      additionalProperties: false,
    },
    buildRequest: (args) => ({
      method: 'POST',
      path: '/api/issues',
      body: {
        title: str(args, 'title'),
        siteId: str(args, 'siteId'),
        ...(args.severity ? { severity: args.severity } : {}),
        ...(args.description !== undefined ? { description: args.description } : {}),
        ...(args.immediateAction !== undefined ? { immediateAction: args.immediateAction } : {}),
        ...(args.dueDate !== undefined ? { dueDate: args.dueDate } : {}),
      },
    }),
  },
  {
    name: 'fieldward_list_template_library',
    description:
      'List the 10 curated, standards-aligned compliance checklist templates (ISO 45001, OSHA 1910, Forklift Daily, LOTO, Fire Safety, Warehouse Racking, Scaffolding, HACCP, Electrical PAT/RCD, EU/PL BHP).',
    permission: 'template:read',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    buildRequest: () => ({ method: 'GET', path: '/api/templates/library' }),
  },
  {
    name: 'fieldward_install_library_template',
    description: 'Install one of the curated compliance templates from the library into the current instance.',
    permission: 'template:manage',
    inputSchema: {
      type: 'object',
      properties: {
        slug: {
          type: 'string',
          description:
            'Library template slug (e.g. iso-45001, osha-1910, forklift-daily, loto-audit, fire-safety, warehouse-racking, scaffolding-height, haccp-hygiene, electrical-pat, bhp-workplace-pl)',
        },
      },
      required: ['slug'],
      additionalProperties: false,
    },
    buildRequest: (args) => ({
      method: 'POST',
      path: `/api/templates/library/${encodeURIComponent(str(args, 'slug'))}/install`,
    }),
  },
  {
    name: 'fieldward_import_csv_template',
    description:
      'Create a reusable Fieldward inspection checklist template from CSV text (comma, semicolon, or tab delimited). Ideal for converting SOP documents, PDFs, or Excel sheets into live inspections.',
    permission: 'template:manage',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', minLength: 3, maxLength: 140 },
        category: { type: 'string', maxLength: 80 },
        description: { type: 'string', maxLength: 1000 },
        csv: {
          type: 'string',
          description:
            'CSV text with header row: section,prompt,type,required,critical,weight,guidance,options,pass_options,min_pass,max_value',
        },
      },
      required: ['name', 'csv'],
      additionalProperties: false,
    },
    buildRequest: (args) => ({
      method: 'POST',
      path: '/api/templates/import/csv',
      body: {
        name: str(args, 'name'),
        csv: str(args, 'csv'),
        ...(args.category !== undefined ? { category: args.category } : {}),
        ...(args.description !== undefined ? { description: args.description } : {}),
      },
    }),
  },
  {
    name: 'fieldward_verify_audit_chain',
    description:
      'Cryptographically verify the SHA-256 hash-chained audit log for this instance and report whether any entry was tampered with or deleted.',
    permission: 'audit:read',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    buildRequest: () => ({ method: 'GET', path: '/api/organizations/current/audit/verify' }),
  },
]

const MCP_RESOURCES: readonly McpResource[] = [
  {
    uri: 'fieldward://openapi',
    name: 'Fieldward OpenAPI 3.1 Specification',
    description: 'Complete machine-readable REST API specification for this Fieldward server.',
    mimeType: 'application/json',
    path: '/api/openapi.json',
  },
  {
    uri: 'fieldward://llms',
    name: 'Fieldward llms.txt Summary',
    description: 'Concise agent discovery and deployment reference.',
    mimeType: 'text/plain',
    path: '/llms.txt',
  },
  {
    uri: 'fieldward://instance/current',
    name: 'Current Instance Configuration',
    description: 'Active tenant metadata, plan limits, features, settings, and caller permissions.',
    mimeType: 'application/json',
    permission: 'org:read',
    path: '/api/organizations/current',
  },
  {
    uri: 'fieldward://templates/library',
    name: 'Compliance Template Library',
    description: 'Curated ISO 45001, OSHA, LOTO, HACCP, and EU BHP checklist catalog.',
    mimeType: 'application/json',
    permission: 'template:read',
    path: '/api/templates/library',
  },
]

function hasPermission(granted: readonly string[], required?: Permission): boolean {
  if (!required) return true
  return granted.includes('*') || granted.includes(required)
}

function rpcOk(id: string | number | null, result: unknown): JsonRpcResponse {
  return { jsonrpc: '2.0', id, result }
}

function rpcErr(id: string | number | null, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: '2.0', id, error: { code, message, ...(data !== undefined ? { data } : {}) } }
}

export function createMcpRoutes(app: Hono<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>()
  routes.use('*', requireAuth)

  /** Forward an internal request using the caller's exact auth & tenant headers. */
  async function forward(
    c: Context<AppEnv>,
    spec: { method: string; path: string; body?: Record<string, unknown> },
  ): Promise<{ ok: boolean; status: number; text: string; contentType: string }> {
    const headers = new Headers()
    const auth = c.req.header('authorization')
    const cookie = c.req.header('cookie')
    const orgSlug = c.req.header('x-org-slug')
    const lang = c.req.header('accept-language')
    const reqId = c.get('requestId')

    if (auth) headers.set('authorization', auth)
    if (cookie) headers.set('cookie', cookie)
    // Preserve the exact tenant resolved by `/api/mcp` (including hostname /
    // X-Forwarded-Host resolution behind reverse proxies) on cookie sub-requests.
    if (orgSlug) {
      headers.set('x-org-slug', orgSlug)
    } else if (!c.get('tokenAuth')) {
      headers.set('x-org-slug', c.get('org').slug)
    }
    if (env.trustProxy) {
      const xff = c.req.header('x-forwarded-for')
      if (xff) headers.set('x-forwarded-for', xff)
    }
    if (lang) headers.set('accept-language', lang)
    if (reqId) headers.set('x-request-id', reqId)
    if (spec.body !== undefined) headers.set('content-type', 'application/json')

    const origin = (() => {
      try {
        return new URL(c.req.url).origin
      } catch {
        return 'http://127.0.0.1'
      }
    })()

    const response = await app.fetch(
      new Request(`${origin}${spec.path}`, {
        method: spec.method,
        headers,
        body: spec.body !== undefined ? JSON.stringify(spec.body) : undefined,
      }),
    )
    const text = await response.text()
    return {
      ok: response.ok,
      status: response.status,
      text,
      contentType: response.headers.get('content-type') ?? 'application/json',
    }
  }

  async function handleRpc(c: Context<AppEnv>, raw: unknown): Promise<JsonRpcResponse | null> {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return rpcErr(null, -32600, 'Invalid JSON-RPC 2.0 request')
    }
    const req = raw as JsonRpcRequest
    const id = req.id === undefined ? null : req.id
    const isNotification = req.id === undefined

    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return isNotification ? null : rpcErr(id, -32600, 'Invalid JSON-RPC 2.0 request')
    }

    const user = c.get('user')
    const params = req.params ?? {}

    switch (req.method) {
      case 'initialize': {
        const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : SUPPORTED_PROTOCOL_VERSIONS[0]
        const protocolVersion = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
          ? requested
          : SUPPORTED_PROTOCOL_VERSIONS[0]
        return rpcOk(id, {
          protocolVersion,
          capabilities: { tools: {}, resources: {} },
          serverInfo: { name: 'fieldward', version: '1.1.0' },
          instructions:
            'Fieldward MCP server. All tools execute inside the authenticated instance with the caller’s exact RBAC permissions and tamper-evident audit logging.',
        })
      }

      case 'notifications/initialized':
      case 'notifications/cancelled':
        return null

      case 'ping':
        return rpcOk(id, {})

      case 'tools/list': {
        const tools = MCP_TOOLS.filter((tool) => hasPermission(user.permissions, tool.permission)).map((tool) => ({
          name: tool.name,
          description: tool.description,
          inputSchema: tool.inputSchema,
        }))
        return rpcOk(id, { tools })
      }

      case 'tools/call': {
        const toolName = typeof params.name === 'string' ? params.name : ''
        const tool = MCP_TOOLS.find((entry) => entry.name === toolName)
        if (!tool) return rpcErr(id, -32602, `Unknown tool "${toolName}"`)

        if (!hasPermission(user.permissions, tool.permission)) {
          return rpcOk(id, {
            isError: true,
            content: [{ type: 'text', text: `Forbidden: missing required permission "${tool.permission}"` }],
          })
        }

        const args =
          params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
            ? (params.arguments as Record<string, unknown>)
            : {}

        let requestSpec: ReturnType<McpTool['buildRequest']>
        try {
          requestSpec = tool.buildRequest(args)
        } catch (error) {
          return rpcOk(id, {
            isError: true,
            content: [{ type: 'text', text: error instanceof Error ? error.message : 'Invalid tool arguments' }],
          })
        }

        const res = await forward(c, requestSpec)
        let formatted = res.text
        try {
          formatted = JSON.stringify(JSON.parse(res.text), null, 2)
        } catch {
          /* plain text response */
        }

        return rpcOk(id, {
          isError: !res.ok,
          content: [{ type: 'text', text: formatted }],
        })
      }

      case 'resources/list': {
        const resources = MCP_RESOURCES.filter((res) => hasPermission(user.permissions, res.permission)).map((res) => ({
          uri: res.uri,
          name: res.name,
          description: res.description,
          mimeType: res.mimeType,
        }))
        return rpcOk(id, { resources })
      }

      case 'resources/read': {
        const uri = typeof params.uri === 'string' ? params.uri : ''
        const resource = MCP_RESOURCES.find((entry) => entry.uri === uri)
        if (!resource) return rpcErr(id, -32602, `Unknown resource "${uri}"`)
        if (!hasPermission(user.permissions, resource.permission)) {
          return rpcErr(id, -32003, `Forbidden: missing permission "${resource.permission}"`)
        }

        const res = await forward(c, { method: 'GET', path: resource.path })
        if (!res.ok) return rpcErr(id, -32000, `Failed to read resource (${res.status})`)

        return rpcOk(id, {
          contents: [{ uri: resource.uri, mimeType: resource.mimeType, text: res.text }],
        })
      }

      default:
        return isNotification ? null : rpcErr(id, -32601, `Method not found: ${req.method}`)
    }
  }

  routes.get('/', (c) =>
    c.json({
      protocol: 'mcp-streamable-http',
      protocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
      endpoint: '/api/mcp',
      authentication: 'Authorization: Bearer fw_pat_… (or session cookie)',
      toolsCount: MCP_TOOLS.length,
    }),
  )

  routes.post('/', mcpLimiter, async (c) => {
    let payload: unknown
    try {
      payload = await c.req.json()
    } catch {
      return c.json(rpcErr(null, -32700, 'Parse error: expected valid JSON-RPC 2.0 body'), 400)
    }

    if (Array.isArray(payload)) {
      if (payload.length === 0) return c.json(rpcErr(null, -32600, 'Empty JSON-RPC batch'), 400)
      if (payload.length > MAX_MCP_BATCH) {
        return c.json(rpcErr(null, -32600, `JSON-RPC batch exceeds maximum of ${MAX_MCP_BATCH} requests`), 400)
      }
      const responses: JsonRpcResponse[] = []
      for (const item of payload) {
        const result = await handleRpc(c, item)
        if (result !== null) responses.push(result)
      }
      if (responses.length === 0) return c.body(null, 202)
      return c.json(responses)
    }

    const result = await handleRpc(c, payload)
    if (result === null) return c.body(null, 202)
    return c.json(result)
  })

  return routes
}
