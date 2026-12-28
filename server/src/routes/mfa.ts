import { Hono } from 'hono'
import { z } from 'zod'
import { and, count, eq, isNull, lt, sql } from 'drizzle-orm'
import { db } from '../db/client'
import { mfaFactors, sessions, users } from '../db/schema'
import { ApiError, badRequest, forbidden, notFound, tooMany, unauthorized, validate } from '../lib/errors'
import { hasEnabledFactor } from '../lib/mfa'
import { recordSync } from '../lib/audit'
import {
  generateRecoveryCodes,
  generateSecret,
  matchTotp,
  otpauthUri,
  verifyRecoveryCode,
} from '../lib/totp'
import { newId } from '../lib/ids'
import { requestMeta } from '../lib/request'
import { listMemberships } from '../lib/tenancy'
import { promoteSession } from '../lib/auth-service'
import { decryptSecret, encryptSecret } from '../lib/secrets'
import { env } from '../env'
import { rateLimit } from '../middleware/rate-limit'
import { requireAuth } from '../middleware/tenancy'
import type { AppEnv } from '../types'
import type { UserRow } from '../lib/serialize'

/**
 * TOTP second factor.
 *
 * Recovery-code hashes live on `users.prefs` (key `mfaRecoveryCodes`): they
 * belong to the person, not to an instance, so a lost phone is recoverable from
 * any of the instances the account belongs to.
 */
const routes = new Hono<AppEnv>()

const RECOVERY_KEY = 'mfaRecoveryCodes'
/** Unconfirmed factors are the ones an attacker could spam to flood a user's list. */
const MAX_PENDING_FACTORS = 3
const RECOVERY_CODE_COUNT = 8

/** Unauthenticated "I lost my phone" path — the hardest limit in the app. */
const recoveryLimiter = rateLimit({ scope: 'mfa:recovery', windowMs: 15 * 60_000, max: 5 })

/** Six-digit codes have a tiny keyspace, so guessing gets its own tighter budget per action. */
const verifyLimiter = rateLimit({ scope: 'mfa:verify', windowMs: 5 * 60_000, max: 10 })
const challengeLimiter = rateLimit({ scope: 'mfa:challenge', windowMs: 5 * 60_000, max: 10 })
const disableLimiter = rateLimit({ scope: 'mfa:disable', windowMs: 5 * 60_000, max: 10 })

function recoveryHashes(prefs: UserRow['prefs']): string[] {
  const value = (prefs ?? {})[RECOVERY_KEY]
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : []
}

async function storeRecoveryHashes(user: UserRow, hashes: string[]): Promise<void> {
  await db
    .update(users)
    .set({ prefs: { ...(user.prefs ?? {}), [RECOVERY_KEY]: hashes } })
    .where(eq(users.id, user.id))
}

/* ------------------------------------------------------------------ *
 * Authenticated factor management
 * ------------------------------------------------------------------ */

routes.get('/factors', requireAuth, async (c) => {
  if (c.get('tokenAuth')) {
    throw forbidden('Multi-factor authentication must be managed from an interactive session')
  }
  // Scoped by user, not by instance: a second factor protects the account, so
  // the caller must see (and be able to remove) factors enrolled anywhere.
  const user = c.get('user')
  const rows = await db
    .select({
      id: mfaFactors.id,
      label: mfaFactors.label,
      method: mfaFactors.method,
      enabled: mfaFactors.enabled,
      createdAt: mfaFactors.createdAt,
      lastUsedAt: mfaFactors.lastUsedAt,
    })
    .from(mfaFactors)
    .where(eq(mfaFactors.userId, user.id))
    .orderBy(mfaFactors.createdAt)

  const [row] = await db.select().from(users).where(eq(users.id, user.id)).limit(1)

  return c.json({
    factors: rows.map((factor) => ({
      ...factor,
      createdAt: factor.createdAt.toISOString(),
      lastUsedAt: factor.lastUsedAt?.toISOString() ?? null,
    })),
    recoveryCodesRemaining: recoveryHashes(row?.prefs ?? null).length,
  })
})

routes.post('/setup', requireAuth, async (c) => {
  if (c.get('tokenAuth')) {
    throw forbidden('Multi-factor authentication must be managed from an interactive session')
  }
  const user = c.get('user')

  // A half-authenticated session (`mfa: false`) may only enrol a *first*
  // factor. Once an enabled factor exists — whether required by instance policy
  // or enrolled voluntarily — an unverified session must prove it first so a
  // password-only attacker cannot enrol their own authenticator on any org.
  if (c.get('mfaVerified') === false && (await hasEnabledFactor(user.id))) {
    throw new ApiError(
      403,
      'Complete multi-factor authentication with an existing authenticator before adding another',
      'mfa_required',
    )
  }

  const body = validate(
    z.object({ label: z.string().trim().min(1).max(60).optional() }),
    await c.req.json().catch(() => ({})),
  )

  const [pending] = await db
    .select({ value: count() })
    .from(mfaFactors)
    .where(and(eq(mfaFactors.userId, user.id), eq(mfaFactors.enabled, false)))
  if ((pending?.value ?? 0) >= MAX_PENDING_FACTORS) {
    throw tooMany(`Confirm or remove one of your ${MAX_PENDING_FACTORS} unconfirmed authenticators first`)
  }

  const secret = generateSecret()
  const id = newId('mfa')
  const label = body.label ?? 'Authenticator app'

  await db.insert(mfaFactors).values({
    id,
    userId: user.id,
    orgId: c.get('org').id,
    method: 'totp',
    // Encrypted at rest: the seed must be readable to verify codes, but a
    // database copy should not be enough to clone someone's authenticator.
    secret: encryptSecret(secret),
    label,
    // Pending until a code proves the authenticator actually holds the secret.
    enabled: false,
    createdAt: new Date(),
    lastUsedAt: null,
  })

  return c.json(
    {
      factorId: id,
      label,
      secret,
      otpauthUri: otpauthUri({
        secret,
        account: user.email,
        issuer: env.isProd ? c.get('org').name : 'Fieldward',
      }),
    },
    201,
  )
})

const verifySchema = z.object({
  factorId: z.string().min(1),
  code: z.string().trim().min(6).max(8),
})

routes.post('/verify', verifyLimiter, requireAuth, async (c) => {
  if (c.get('tokenAuth')) {
    throw forbidden('Multi-factor authentication must be managed from an interactive session')
  }
  const actor = c.get('user')
  const org = c.get('org')

  if (c.get('mfaVerified') === false && (await hasEnabledFactor(actor.id))) {
    throw new ApiError(
      403,
      'Complete multi-factor authentication with an existing authenticator first',
      'mfa_required',
    )
  }

  const body = validate(verifySchema, await c.req.json())

  const [factor] = await db
    .select()
    .from(mfaFactors)
    .where(and(eq(mfaFactors.id, body.factorId), eq(mfaFactors.userId, actor.id)))
    .limit(1)
  if (!factor) throw notFound('Authenticator not found')

  const match = matchTotp(decryptSecret(factor.secret), body.code)
  if (!match || (factor.enabled && match.counter <= factor.lastCounter)) {
    throw badRequest('That code is not valid')
  }

  // Re-verifying an enabled factor is how a user rotates lost recovery codes.
  const { codes, hashes } = await generateRecoveryCodes(RECOVERY_CODE_COUNT)
  const now = new Date()

  await db
    .update(mfaFactors)
    .set({ enabled: true, lastUsedAt: now, lastCounter: match.counter })
    .where(eq(mfaFactors.id, factor.id))

  const [user] = await db.select().from(users).where(eq(users.id, actor.id)).limit(1)
  if (user) await storeRecoveryHashes(user, hashes)

  await recordSync({
    userId: actor.id,
    actorName: actor.name,
    orgId: org.id,
    requestId: c.get('requestId'),
    action: 'mfa.enabled',
    entity: 'mfa_factor',
    entityId: factor.id,
    summary: `${actor.name} enabled a TOTP authenticator (${factor.label ?? 'unlabelled'})`,
  })

  // Enrolling *is* proving possession, so a session that was holding back on the
  // second factor is released here rather than demanding a second code.
  await promoteSession(c, user as UserRow)

  // The only time the plaintext codes are available — they are hashed at rest.
  return c.json({
    ok: true,
    factorId: factor.id,
    enabled: true,
    mfaVerified: true,
    recoveryCodes: codes,
  })
})

const challengeSchema = z.object({ code: z.string().trim().min(6).max(40) })

/**
 * Step-up: prove the second factor for a session that is already signed in but
 * held back by `features.mfaRequired`. Accepts a TOTP code from any confirmed
 * authenticator, or a recovery code as the fallback when the phone is gone.
 */
routes.post('/challenge', challengeLimiter, requireAuth, async (c) => {
  if (c.get('tokenAuth')) {
    throw forbidden('Multi-factor authentication must be completed from an interactive session')
  }
  const user = c.get('user')
  const org = c.get('org')
  const body = validate(challengeSchema, await c.req.json())

  const factors = await db
    .select()
    .from(mfaFactors)
    .where(and(eq(mfaFactors.userId, user.id), eq(mfaFactors.enabled, true)))

  let method: 'totp' | 'recovery' | null = null
  let matched: string | null = null
  let matchedCounter = 0

  // One pass: matching and choosing the factor used to be two loops over the
  // same set, doubling the HMAC work for every challenge.
  const hits = factors
    .map((factor) => ({ factor, match: matchTotp(decryptSecret(factor.secret), body.code) }))
    // A spent step is refused even though the code itself is still arithmetically
    // valid, which is the whole point of tracking the counter.
    .filter((entry) => entry.match !== null && entry.match.counter > entry.factor.lastCounter)

  if (hits.length > 0) {
    // Atomically advance `lastCounter` only if it is still below `matchedCounter`
    // so concurrent requests cannot spend the same TOTP step twice.
    for (const hit of hits) {
      const [spent] = await db
        .update(mfaFactors)
        .set({ lastUsedAt: new Date(), lastCounter: hit.match!.counter })
        .where(and(eq(mfaFactors.id, hit.factor.id), lt(mfaFactors.lastCounter, hit.match!.counter)))
        .returning({ id: mfaFactors.id })
      if (spent) {
        method = 'totp'
        matched = hit.factor.id
        matchedCounter = hit.match!.counter
        break
      }
    }
  } else {
    // A recovery code is single-use: lock/serialize verification and spend
    // inside a transaction so concurrent requests cannot reuse the same code.
    const spentRecovery = await db.transaction(async (tx) => {
      if (env.dbDriver === 'postgres') {
        await (tx as unknown as { execute: (query: unknown) => Promise<unknown> }).execute(
          sql`SELECT pg_advisory_xact_lock(hashtext(${`mfa:${user.id}`}))`,
        )
      }
      const [row] = await tx.select().from(users).where(eq(users.id, user.id)).limit(1)
      const stored = recoveryHashes(row?.prefs ?? null)
      let index = -1
      for (let position = 0; position < stored.length; position += 1) {
        if (await verifyRecoveryCode(body.code, stored[position]!)) {
          index = position
          break
        }
      }
      if (index < 0) return false
      await tx
        .update(users)
        .set({ prefs: { ...(row!.prefs ?? {}), [RECOVERY_KEY]: stored.filter((_, i) => i !== index) } })
        .where(eq(users.id, user.id))
      return true
    })
    if (spentRecovery) method = 'recovery'
  }

  // One message for both failure modes: never reveal whether a code was close.
  if (!method) throw badRequest('That code is not valid')
  void matchedCounter

  const [full] = await db.select().from(users).where(eq(users.id, user.id)).limit(1)
  await promoteSession(c, full as UserRow)

  await recordSync({
    userId: user.id,
    actorName: user.name,
    orgId: org.id,
    requestId: c.get('requestId'),
    action: 'mfa.verified',
    entity: 'user',
    entityId: user.id,
    summary: `${user.name} completed multi-factor authentication (${method})`,
    meta: { method, factorId: matched },
    ip: requestMeta(c).ip,
  })

  // `full` was read after the code was spent, so its count is already the
  // remaining one — subtracting again would under-report by one.
  const remaining = method === 'recovery' ? recoveryHashes(full?.prefs ?? null).length : null
  return c.json({ ok: true, mfaVerified: true, method, recoveryCodesRemaining: remaining })
})

routes.post('/disable', disableLimiter, requireAuth, async (c) => {
  if (c.get('tokenAuth')) {
    throw forbidden('Multi-factor authentication must be managed from an interactive session')
  }
  const actor = c.get('user')
  const org = c.get('org')

  if (c.get('mfaVerified') === false) {
    throw new ApiError(
      403,
      'Complete multi-factor authentication before removing an authenticator',
      'mfa_required',
    )
  }

  const body = validate(verifySchema, await c.req.json())

  const [factor] = await db
    .select()
    .from(mfaFactors)
    .where(and(eq(mfaFactors.id, body.factorId), eq(mfaFactors.userId, actor.id)))
    .limit(1)
  if (!factor) throw notFound('Authenticator not found')

  // Proving a fresh unspent code before deleting keeps an observed code from
  // being replayed to remove an enabled second factor.
  const match = matchTotp(decryptSecret(factor.secret), body.code)
  if (!match || (factor.enabled && match.counter <= factor.lastCounter)) {
    throw badRequest('That code is not valid')
  }

  await db.delete(mfaFactors).where(eq(mfaFactors.id, factor.id))

  // Recovery codes are per account, so they only lapse once the account has
  // no working authenticator left — removing one of two must not strand it.
  const [remaining] = await db
    .select({ value: count() })
    .from(mfaFactors)
    .where(and(eq(mfaFactors.userId, actor.id), eq(mfaFactors.enabled, true)))
  const [user] = await db.select().from(users).where(eq(users.id, actor.id)).limit(1)
  if (user && (remaining?.value ?? 0) === 0) await storeRecoveryHashes(user, [])

  await recordSync({
    userId: actor.id,
    actorName: actor.name,
    orgId: org.id,
    requestId: c.get('requestId'),
    action: 'mfa.disabled',
    entity: 'mfa_factor',
    entityId: factor.id,
    summary: `${actor.name} removed the TOTP authenticator “${factor.label ?? factor.id}”`,
  })

  return c.json({ ok: true, factorId: factor.id })
})

/* ------------------------------------------------------------------ *
 * Account recovery
 * ------------------------------------------------------------------ */

const recoverySchema = z.object({
  email: z.string().trim().toLowerCase().email(),
  code: z.string().trim().min(1).max(40),
})

/**
 * Public on purpose — the caller has lost their phone, so they cannot
 * authenticate. A valid recovery code is a bearer secret of the same strength
 * as the second factor, hence the aggressive rate limit and the fact that
 * success disables MFA and drops every live session.
 */
routes.post('/recovery', recoveryLimiter, async (c) => {
  const body = validate(recoverySchema, await c.req.json())

  const [user] = await db.select().from(users).where(eq(users.email, body.email)).limit(1)
  // One message for every failure so this endpoint cannot be used to
  // enumerate which addresses have MFA or recovery codes.
  const failure = unauthorized('That recovery code is not valid')

  const DUMMY_RECOVERY_HASH =
    'scrypt$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
  const stored = recoveryHashes(user?.prefs ?? null)
  // Always run a fixed number of scrypt verifications without short-circuiting
  // so response timing cannot reveal whether the account exists, has MFA, or
  // how many recovery codes remain.
  let matchedCode = false
  for (let i = 0; i < RECOVERY_CODE_COUNT; i += 1) {
    const hash = i < stored.length ? stored[i]! : DUMMY_RECOVERY_HASH
    const ok = await verifyRecoveryCode(body.code, hash)
    if (i < stored.length && ok) matchedCode = true
  }
  if (!user || stored.length === 0 || !matchedCode) throw failure

  // A lost phone leaves no way to re-enrol, so recovery resets the second
  // factor completely; the audit entry is the compensating control.
  const removed = await db
    .delete(mfaFactors)
    .where(eq(mfaFactors.userId, user.id))
    .returning({ id: mfaFactors.id })

  await db
    .update(users)
    .set({ prefs: { ...(user.prefs ?? {}), [RECOVERY_KEY]: [] } })
    .where(eq(users.id, user.id))

  // Anything already signed in was signed in under the old second factor.
  const revoked = await db
    .update(sessions)
    .set({ revokedAt: new Date() })
    .where(and(eq(sessions.userId, user.id), isNull(sessions.revokedAt)))
    .returning({ id: sessions.id })

  // This route is unauthenticated, so there is no c.get('org'); the entry is
  // filed against the user's primary instance to keep the chain per-org.
  const [primary] = await listMemberships(user.id)

  await recordSync({
    userId: user.id,
    actorName: `${user.name} (recovery)`,
    orgId: primary?.orgId ?? null,
    requestId: c.get('requestId'),
    action: 'mfa.recovered',
    entity: 'user',
    entityId: user.id,
    summary: `${user.name} reset multi-factor authentication with a recovery code`,
    meta: { factorsRemoved: removed.length, sessionsRevoked: revoked.length },
    // A password reset without an IP is not an audit trail.
    ip: requestMeta(c).ip,
  })

  return c.json({ ok: true, factorsRemoved: removed.length, sessionsRevoked: revoked.length })
})

export default routes
