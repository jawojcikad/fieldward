import { Hono } from 'hono'
import { and, eq } from 'drizzle-orm'
import { db } from '../db/client'
import { uploads } from '../db/schema'
import { env } from '../env'
import { forbidden, notFound } from '../lib/errors'
import { requireAuth } from '../middleware/auth'
import { extensionForMime } from './uploads'
import type { AppEnv } from '../types'

const routes = new Hono<AppEnv>()

/** Authenticated photo/PDF delivery. Path is derived from the id, never the client. */
routes.get('/:id', requireAuth, async (c) => {
  const actor = c.get('user')
  const canReadFiles =
    actor.permissions.includes('*') ||
    actor.permissions.includes('inspection:read') ||
    actor.permissions.includes('issue:read') ||
    actor.permissions.includes('report:read') ||
    actor.permissions.includes('org:read')
  if (!canReadFiles) throw forbidden('You do not have permission to view attachments')
  const id = c.req.param('id')
  const orgId = c.get('org').id
  // Photos belong to the instance that uploaded them.
  const [row] = await db
    .select()
    .from(uploads)
    .where(and(eq(uploads.id, id), eq(uploads.orgId, orgId)))
    .limit(1)
  if (!row) throw notFound('File not found')

  const extension = extensionForMime(row.mime)
  const file = Bun.file(`${env.uploadDir}/${id.slice(4, 8)}/${id}${extension ? `.${extension}` : ''}`)
  if (!(await file.exists())) throw notFound('File is no longer stored')

  const safeFilename = row.filename.replace(/[\r\n"\\]/g, '_').replace(/[^\x20-\x7e]/g, '_') || row.id
  const allowInline = row.mime.startsWith('image/') && row.mime !== 'image/svg+xml'
  c.header('Content-Type', row.mime)
  c.header('Content-Length', String(row.size))
  c.header('Cache-Control', 'private, max-age=31536000, immutable')
  c.header('X-Content-Type-Options', 'nosniff')
  c.header('Content-Security-Policy', "default-src 'none'; sandbox")
  c.header('Content-Disposition', `${allowInline ? 'inline' : 'attachment'}; filename="${safeFilename}"`)
  return c.body(file)
})

export default routes
