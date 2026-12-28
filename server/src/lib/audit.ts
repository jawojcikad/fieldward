import { createHash } from 'node:crypto'
import { and, asc, desc, eq, gt, isNull, sql } from 'drizzle-orm'
import { auditLog } from '../db/schema'
import { db } from '../db/client'
import { env } from '../env'
import { newId } from './ids'
import { broadcast } from './sse'

/** Exact scope filter: `orgId === null` scopes strictly to global/system rows. */
const orgScope = (orgId: string | null) => (orgId === null ? isNull(auditLog.orgId) : eq(auditLog.orgId, orgId))

/** In-process write serialiser so concurrent audit appends never race on seq/prevHash. */
let writeQueue: Promise<void> = Promise.resolve()

export function enqueueAuditWrite<T>(task: () => Promise<T>): Promise<T> {
  const next = writeQueue.then(task, task)
  writeQueue = next.then(
    () => undefined,
    () => undefined,
  )
  return next
}

export const AUDIT_PG_LOCK_KEY = 73504782

export interface AuditInput {
  userId?: string | null
  actorName?: string
  action: string
  entity: string
  entityId?: string | null
  summary: string
  meta?: Record<string, unknown> | null
  ip?: string | null
  requestId?: string | null
  orgId?: string | null
}

/** The genesis value of the per-instance audit chain. */
export const CHAIN_SEED = '0'.repeat(64)

/** Current hash formula. Bump only with a migration that backfills the column. */
export const CHAIN_VERSION = 2

export interface ChainEntry {
  orgId?: string | null
  action: string
  entity: string
  entityId?: string | null
  summary: string
  at: Date
  seq?: number
  userId?: string | null
  actorName?: string | null
}

/**
 * Tamper-evident chaining.
 *
 * hash = sha256(prevHash | canonical fields)
 *
 * Any edit or deletion of a historical entry changes that entry's hash, which
 * breaks every subsequent link. `/api/audit/verify` walks the chain and
 * reports the first divergence, so an auditor can prove the trail was not
 * rewritten after the fact.
 *
 * Version 1 covered only what the entry *said* — instance, action, entity,
 * summary, timestamp. It did not cover *who* said it, so rewriting `user_id`,
 * `actor_name` or `meta` on a row left the chain reporting `ok: true`. For a
 * compliance trail that is the one attribute that has to be unforgeable, so
 * version 2 adds the sequence number and the attribution.
 *
 * The version is stored per row rather than assumed, so a chain written before
 * the upgrade still verifies against the formula that produced it.
 */
/**
 * Deterministic JSON serialisation with recursively sorted object keys.
 *
 * PostgreSQL `jsonb` reorders object keys on storage (by key length, then
 * lexicographically), whereas SQLite preserves insertion order. Sorting keys
 * guarantees `chainHash` computes the exact same digest on both engines.
 */
function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return 'null'
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`
  }
  return JSON.stringify(value)
}

export function chainHash(entry: ChainEntry, prevHash: string, version = CHAIN_VERSION): string {
  const fields = [
    prevHash,
    entry.orgId ?? '',
    entry.action,
    entry.entity,
    entry.entityId ?? '',
    entry.summary,
    // Seconds, not milliseconds: `timestamp` columns round-trip through
    // whole seconds, so hashing milliseconds would make every freshly
    // written row look tampered with on the next verification.
    String(Math.floor(new Date(entry.at).getTime() / 1000)),
  ]

  if (version >= 2) {
    // `meta` and `ip` are JSON/nullable and are folded in as stable text.
    fields.push(
      String(entry.seq ?? ''),
      entry.userId ?? '',
      entry.actorName ?? '',
      canonicalJson((entry as { meta?: unknown }).meta ?? null),
      (entry as { ip?: string | null }).ip ?? '',
    )
  }

  return createHash('sha256').update(fields.join('|')).digest('hex')
}

async function headOf(orgId: string | null, executor: typeof db = db): Promise<string> {
  const [last] = await executor
    .select({ hash: auditLog.hash })
    .from(auditLog)
    .where(orgScope(orgId))
    .orderBy(desc(auditLog.seq))
    .limit(1)
  return last?.hash ?? CHAIN_SEED
}

async function nextSeq(executor: typeof db = db): Promise<number> {
  const [row] = await executor.select({ max: sql<number | null>`max(${auditLog.seq})` }).from(auditLog)
  return (row?.max ?? 0) + 1
}

/** A lost race on the unique `seq` index, as opposed to any other fault. */
const isSeqConflict = (error: unknown): boolean => {
  const message = error instanceof Error ? error.message : String(error)
  return /UNIQUE constraint failed: audit_log\.seq|duplicate key value violates unique constraint/i.test(message)
}

/**
 * Append-only trail. Never throws: an audit failure must not fail the action
 * being audited, but it is logged to stderr.
 */
export function record(input: AuditInput): void {
  void recordSync(input).catch((error: unknown) => {
    console.error('[audit] failed to record', input.action, error)
  })
}

/**
 * Writes the audit entry and its chain link in one insert — used where the
 * chain must not be able to lag behind the log itself.
 */
/**
 * Writes the entry and its chain link in a single insert, so the chain can
 * never lag behind the log itself.
 */
export async function recordSync(input: AuditInput): Promise<void> {
  const row = {
    orgId: input.orgId ?? null,
    action: input.action,
    entity: input.entity,
    entityId: input.entityId ?? null,
    summary: input.summary,
    at: new Date(),
  }
  const id = newId('aud')
  const actorName = input.actorName ?? 'System'

  const inserted = await enqueueAuditWrite(async () => {
    for (let attempt = 0; attempt < 10; attempt += 1) {
      try {
        await db.transaction(async (tx) => {
          // On PostgreSQL, acquire a transaction-scoped advisory lock so
          // multiple API replicas append to the chain strictly in order.
          if (env.dbDriver === 'postgres') {
            await (tx as unknown as { execute: (query: unknown) => Promise<unknown> }).execute(
              sql`SELECT pg_advisory_xact_lock(${AUDIT_PG_LOCK_KEY})`,
            )
          }
          const txDb = tx as unknown as typeof db
          const seq = await nextSeq(txDb)
          const chainHead = await headOf(row.orgId, txDb)
          const entry = {
            ...row,
            seq,
            userId: input.userId ?? null,
            actorName,
            meta: input.meta ?? null,
            ip: input.ip ?? null,
          }
          await tx.insert(auditLog).values({
            id,
            at: row.at,
            seq,
            userId: input.userId ?? null,
            actorName,
            action: input.action,
            entity: input.entity,
            entityId: input.entityId ?? null,
            summary: input.summary,
            meta: input.meta ?? null,
            ip: input.ip ?? null,
            requestId: input.requestId ?? null,
            orgId: row.orgId,
            prevHash: chainHead,
            hash: chainHash(entry, chainHead, CHAIN_VERSION),
            chainVersion: CHAIN_VERSION,
          })
        })
        return true
      } catch (error) {
        if (!isSeqConflict(error)) throw error
        await Bun.sleep(5 * (attempt + 1))
      }
    }
    return false
  })

  if (!inserted) {
    console.error('[audit] could not allocate a sequence after 10 attempts', input.action)
    return
  }
  broadcast(
    'activity',
    {
      id: null,
      orgId: row.orgId,
      action: input.action,
      entity: input.entity,
      entityId: input.entityId ?? null,
      summary: input.summary,
      actorName,
      at: row.at.toISOString(),
    },
    row.orgId,
  )
}

/** Walks an instance's entire chain in keyset pages and reports the first broken link. */
export async function verifyChain(orgId: string | null, pageSize = 5_000): Promise<{
  ok: boolean
  checked: number
  brokenAt: { id: string; seq: number; at: string; action: string; reason: 'hash-mismatch' | 'link-mismatch' } | null
}> {
  let prev = CHAIN_SEED
  let checked = 0
  let lastSeq = 0

  for (;;) {
    const rows = await db
      .select()
      .from(auditLog)
      .where(and(orgScope(orgId), gt(auditLog.seq, lastSeq)))
      .orderBy(asc(auditLog.seq))
      .limit(pageSize)
    if (rows.length === 0) break

    for (const row of rows) {
      lastSeq = row.seq
      if (!row.hash) continue // entry predates chaining
      checked += 1

      if (row.prevHash !== prev) {
        return {
          ok: false,
          checked,
          brokenAt: { id: row.id, seq: row.seq, at: row.at.toISOString(), action: row.action, reason: 'link-mismatch' },
        }
      }
      // Each row is checked against the formula that produced it, so chains
      // written before version 2 keep verifying.
      if (chainHash(row, row.prevHash ?? CHAIN_SEED, row.chainVersion ?? 1) !== row.hash) {
        return {
          ok: false,
          checked,
          brokenAt: { id: row.id, seq: row.seq, at: row.at.toISOString(), action: row.action, reason: 'hash-mismatch' },
        }
      }
      prev = row.hash
    }
    if (rows.length < pageSize) break
  }

  return { ok: true, checked, brokenAt: null }
}

/**
 * Recovery path for a broken chain.
 *
 * Runs inside the same write-serialisation queue + PostgreSQL advisory lock as
 * `recordSync` so concurrent writes cannot interleave with re-anchoring.
 */
export async function reanchorChain(orgId: string | null): Promise<{ relinked: number; reason: string | null }> {
  const { before, relinked } = await enqueueAuditWrite(async () => {
    const before = await verifyChain(orgId)
    let relinked = 0
    await db.transaction(async (tx) => {
      if (env.dbDriver === 'postgres') {
        await (tx as unknown as { execute: (query: unknown) => Promise<unknown> }).execute(
          sql`SELECT pg_advisory_xact_lock(${AUDIT_PG_LOCK_KEY})`,
        )
      }
      const rows = await tx
        .select()
        .from(auditLog)
        .where(orgScope(orgId))
        .orderBy(asc(auditLog.seq))

      let prev = CHAIN_SEED
      for (const row of rows) {
        const hash = chainHash(row, prev, CHAIN_VERSION)
        if (row.hash !== hash || row.prevHash !== prev || row.chainVersion !== CHAIN_VERSION) {
          await tx
            .update(auditLog)
            .set({ prevHash: prev, hash, chainVersion: CHAIN_VERSION })
            .where(eq(auditLog.id, row.id))
          relinked += 1
        }
        prev = hash
      }
    })
    return { before, relinked }
  })

  if (!before.ok && relinked > 0) {
    await recordSync({
      actorName: 'System',
      orgId,
      action: 'audit.chain_reanchored',
      entity: 'audit',
      entityId: null,
      summary: `Audit chain re-anchored after tampering was detected at entry ${before.brokenAt?.id}`,
      meta: { brokenAt: before.brokenAt, relinked },
    })
  }

  return { relinked, reason: before.brokenAt?.reason ?? null }
}
