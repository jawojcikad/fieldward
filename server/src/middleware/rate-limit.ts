import { createMiddleware } from 'hono/factory'
import { tooMany } from '../lib/errors'
import { env } from '../env'
import { clientIp } from '../lib/request'
import { getPublisher } from '../lib/redis'
import type { AppEnv } from '../types'

interface Bucket {
  count: number
  resetAt: number
}

/**
 * Fallback store for a single node. With Redis configured this is not used:
 * a per-process Map would give every node its own budget, so a fleet behind a
 * load balancer would allow N times the intended rate.
 */
const buckets = new Map<string, Bucket>()
const MAX_BUCKETS = 10_000

function sweep(now: number): void {
  for (const [key, bucket] of buckets) {
    if (bucket.resetAt <= now) buckets.delete(key)
  }
}

// Sweep expired rate-limit entries periodically rather than scanning on every request.
const sweepTimer = setInterval(() => sweep(Date.now()), 60_000)
sweepTimer.unref?.()

export interface RateLimitOptions {
  /** Sliding window length. */
  windowMs: number
  /** Allowed requests per window. */
  max: number
  /** Namespace so different routes do not share a budget. */
  scope: string
}

interface Verdict {
  count: number
  resetAt: number
}

/**
 * Atomic INCR, with the expiry set only on the first hit of a window. Two nodes
 * racing on the same key therefore agree on the counter, and the window cannot
 * be extended by a later request.
 */
async function hitShared(key: string, windowMs: number): Promise<Verdict> {
  const redis = getPublisher(env.redisUrl)!
  const redisKey = `fieldward:rl:${key}`
  const count = await redis.command('INCR', redisKey)
  const hits = typeof count === 'number' ? count : 1
  if (hits === 1) await redis.command('PEXPIRE', redisKey, String(windowMs))
  const ttl = await redis.command('PTTL', redisKey)
  // Self-heal if a prior failure between INCR and PEXPIRE left the key without a TTL.
  if (ttl === -1) {
    await redis.command('PEXPIRE', redisKey, String(windowMs))
  }
  const remaining = typeof ttl === 'number' && ttl > 0 ? ttl : windowMs
  return { count: hits, resetAt: Date.now() + remaining }
}

function hitLocal(key: string, windowMs: number): Verdict {
  const now = Date.now()
  const bucket = buckets.get(key)
  if (!bucket || bucket.resetAt <= now) {
    if (buckets.size >= MAX_BUCKETS) {
      sweep(now)
      if (buckets.size >= MAX_BUCKETS) {
        const oldest = buckets.keys().next().value
        if (oldest !== undefined) buckets.delete(oldest)
      }
    }
    const fresh = { count: 1, resetAt: now + windowMs }
    buckets.set(key, fresh)
    return fresh
  }
  bucket.count += 1
  return bucket
}

/**
 * Fixed-window limiter. In-process for a single node, fleet-wide through Redis
 * when one is configured — and if Redis fails mid-request the request is
 * allowed rather than locked out, because a rate limiter must never be the
 * reason an API stops working.
 */
export const rateLimit = (options: RateLimitOptions) =>
  createMiddleware<AppEnv>(async (c, next) => {
    const key = `${options.scope}:${clientIp(c)}`

    let verdict: Verdict
    if (env.redisUrl) {
      try {
        verdict = await hitShared(key, options.windowMs)
      } catch {
        verdict = hitLocal(key, options.windowMs)
      }
    } else {
      verdict = hitLocal(key, options.windowMs)
    }

    if (verdict.count > options.max) {
      const retryAfter = Math.max(1, Math.ceil((verdict.resetAt - Date.now()) / 1000))
      c.header('Retry-After', String(retryAfter))
      throw tooMany('Too many requests, slow down', { retryAfter })
    }

    await next()
  })

export const resetRateLimits = (): void => buckets.clear()

/** Which limiter is actually enforcing, for `/api/status`. */
export const rateLimiterDescription = (): string => (env.redisUrl ? 'redis' : 'in-process')
