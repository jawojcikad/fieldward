#!/usr/bin/env node
/**
 * Fieldward stdio MCP bridge (`@fieldward/mcp`).
 *
 * Zero-dependency JSON-RPC 2.0 stdio <-> Streamable HTTP bridge for MCP clients
 * (Claude Desktop, Claude Code, Cursor, Antigravity, Codex) that launch local
 * stdio MCP commands.
 *
 * Environment variables:
 *   FIELDWARD_URL    Base URL of your Fieldward server (e.g. https://safety.example.com)
 *   FIELDWARD_TOKEN  Scoped API token (fw_pat_...) minted in Security -> API tokens
 *   FIELDWARD_ORG    Optional instance slug (X-Org-Slug) for multi-tenant deployments
 */
import { createInterface } from 'node:readline'

const baseUrl = (process.env.FIELDWARD_URL ?? 'http://127.0.0.1:8787').replace(/\/+$/, '')
const token = process.env.FIELDWARD_TOKEN?.trim()
const orgSlug = process.env.FIELDWARD_ORG?.trim()

if (!token) {
  process.stderr.write(
    '[fieldward-mcp] Missing FIELDWARD_TOKEN environment variable (mint a scoped fw_pat_... token in Fieldward -> Security -> API tokens).\n',
  )
  process.exit(1)
}

const endpoint = `${baseUrl}/api/mcp`

function writeMessage(payload) {
  process.stdout.write(`${JSON.stringify(payload)}\n`)
}

async function forwardLine(line) {
  let parsed
  try {
    parsed = JSON.parse(line)
  } catch {
    writeMessage({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Invalid JSON on stdin' } })
    return
  }

  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${token}`,
  }
  if (orgSlug) headers['X-Org-Slug'] = orgSlug

  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(parsed),
    })

    // Notifications return 202 with no body.
    if (response.status === 202) return

    const text = await response.text()
    if (!text.trim()) return

    if (!response.ok) {
      let message = `HTTP ${response.status}`
      try {
        const err = JSON.parse(text)
        message = err?.error?.message ?? message
      } catch {
        /* raw text */
      }
      if (parsed && typeof parsed === 'object' && 'id' in parsed && parsed.id !== undefined) {
        writeMessage({ jsonrpc: '2.0', id: parsed.id, error: { code: -32000, message } })
      }
      return
    }

    process.stdout.write(`${text.trim()}\n`)
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Network error connecting to Fieldward'
    if (parsed && typeof parsed === 'object' && 'id' in parsed && parsed.id !== undefined) {
      writeMessage({ jsonrpc: '2.0', id: parsed.id, error: { code: -32000, message } })
    } else {
      process.stderr.write(`[fieldward-mcp] ${message}\n`)
    }
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity })
rl.on('line', (line) => {
  const trimmed = line.trim()
  if (!trimmed) return
  void forwardLine(trimmed)
})
