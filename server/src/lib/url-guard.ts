/**
 * SSRF guard for outbound URLs.
 *
 * Shared by webhook registration and webhook delivery: a URL that was public
 * when it was saved can resolve to something else minutes later, so checking
 * only at registration is checking too early.
 */
import { lookup } from 'node:dns/promises'
import http from 'node:http'
import https from 'node:https'
import { isIP, type LookupFunction } from 'node:net'
import { env } from '../env'
import { badRequest } from './errors'

export interface PinnedTarget {
  url: URL
  address: string
  family: 4 | 6
}

const PRIVATE_V4: [RegExp, string][] = [
  [/^0\./, 'this-network'],
  [/^10\./, 'private'],
  [/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, 'carrier-grade NAT'],
  [/^127\./, 'loopback'],
  [/^169\.254\./, 'link-local'],
  [/^172\.(1[6-9]|2\d|3[01])\./, 'private'],
  [/^192\.168\./, 'private'],
  [/^198\.(18|19)\./, 'benchmark'],
  [/^(22[4-9]|23\d)\./, 'multicast'],
  [/^(24\d|25[0-5])\./, 'reserved'],
]

/** Hostnames that point back inside our own network by convention. */
const BLOCKED_HOSTNAMES = new Set(['localhost', 'localhost.localdomain', 'metadata', 'metadata.google.internal'])

/**
 * Expands `::ffff:a.b.c.d` and `::ffff:xxxx:xxxx` into the dotted quad they
 * really are.
 *
 * `new URL()` normalises the dotted form to hex, so `https://[::ffff:169.254.169.254]/`
 * arrives here as `::ffff:a9fe:a9fe` and a dotted-quad pattern can never match
 * it. That made `https://[::ffff:a9fe:a9fe]/` — the cloud metadata endpoint —
 * pass the guard in every environment.
 */
function expandMappedIPv4(host: string): string | null {
  // Handle dotted IPv4 tail first (`::ffff:127.0.0.1` or `0:0:0:0:0:ffff:127.0.0.1`),
  // where the IPv4 literal occupies the final 32 bits (two 16-bit groups).
  const lastColon = host.lastIndexOf(':')
  if (lastColon !== -1 && host.slice(lastColon + 1).includes('.')) {
    const ipv4 = host.slice(lastColon + 1)
    if (isIP(ipv4) !== 4) return null
    // Preserve `::` when the dotted IPv4 immediately follows `::` (e.g. `64:ff9b::169.254.169.254`).
    const prefix = host[lastColon - 1] === ':' ? host.slice(0, lastColon + 1) : host.slice(0, lastColon)
    let prefixGroups: string[]
    if (prefix.includes('::')) {
      const [h = '', t = ''] = prefix.split('::')
      const head = h.split(':').filter(Boolean)
      const tail = t.split(':').filter(Boolean)
      const missing = 6 - head.length - tail.length
      if (missing < 0) return null
      prefixGroups = [...head, ...Array.from({ length: missing }, () => '0'), ...tail]
    } else {
      prefixGroups = prefix.split(':').filter(Boolean)
    }
    if (prefixGroups.length !== 6) return null
    if (!prefixGroups.every((group) => /^[0-9a-f]{1,4}$/i.test(group))) return null
    const v = (i: number) => Number.parseInt(prefixGroups[i]!, 16)
    const isMappedOrCompat =
      prefixGroups.slice(0, 5).every((_, i) => v(i) === 0) && (v(5) === 0 || v(5) === 0xffff)
    // RFC 2765 IPv4-translated prefix ::ffff:0:0/96
    const isTranslated =
      prefixGroups.slice(0, 4).every((_, i) => v(i) === 0) && v(4) === 0xffff && v(5) === 0
    // Well-known NAT64 prefix 64:ff9b::/96 and RFC 8215 local-use NAT64 64:ff9b:1::/48
    const isNat64 =
      v(0) === 0x0064 &&
      v(1) === 0xff9b &&
      (v(2) === 0x0001 || (v(2) === 0 && prefixGroups.slice(3, 6).every((_, i) => v(i + 3) === 0)))
    return isMappedOrCompat || isTranslated || isNat64 ? ipv4 : null
  }

  // `::ffff:xxxx:xxxx` (mapped, RFC 4291), `::xxxx:xxxx` (compatible, deprecated),
  // and `64:ff9b::xxxx:xxxx` (NAT64, RFC 6052).
  let groups: string[]
  if (host.includes('::')) {
    const head = host.split('::')[0]!.split(':').filter(Boolean)
    const tail = host.split('::')[1]?.split(':').filter(Boolean) ?? []
    const missing = 8 - head.length - tail.length
    if (missing < 0) return null
    groups = [...head, ...Array.from({ length: missing }, () => '0'), ...tail]
  } else {
    groups = host.split(':')
  }

  if (groups.length !== 8) return null
  if (!groups.every((group) => /^[0-9a-f]{1,4}$/i.test(group))) return null

  const value = (index: number): number => Number.parseInt(groups[index]!, 16)
  const leadingZero = groups.slice(0, 5).every((_, index) => value(index) === 0)
  const isTranslated =
    groups.slice(0, 4).every((_, index) => value(index) === 0) && value(4) === 0xffff && value(5) === 0
  const isNat64 =
    value(0) === 0x0064 &&
    value(1) === 0xff9b &&
    (value(2) === 0x0001 || (value(2) === 0 && groups.slice(3, 6).every((_, index) => value(index + 3) === 0)))

  // Group 6 decides which form this is: `ffff` for mapped, `0` for compatible.
  // Anything else is an ordinary IPv6 address that merely starts with zeroes.
  const sixth = value(5)
  const mapped = leadingZero && sixth === 0xffff
  const compatible = leadingZero && sixth === 0 && (value(6) !== 0 || value(7) !== 0)
  if (!mapped && !compatible && !isTranslated && !isNat64) return null

  const high = value(6)
  const low = value(7)
  return [high >> 8, high & 0xff, low >> 8, low & 0xff].join('.')
}

/** Why an address is unusable, or null when it is publicly routable. */
export function classifyAddress(address: string): string | null {
  // URL.hostname keeps IPv6 in brackets; strip brackets and any IPv6 zone id (%eth0).
  const host = address.replace(/^\[|\]$/g, '').split('%')[0]!.toLowerCase()

  // Loopback and the unspecified address are handled before the mapped-address
  // expansion, which would otherwise report `::1` as 0.0.0.1.
  if (isIP(host) === 6) {
    if (host === '::' || host === '::1') return 'loopback'
    if (/^0*(:0*)*$/.test(host)) return 'loopback'
  }

  const mapped = expandMappedIPv4(host)
  if (mapped) return classifyAddress(mapped)

  if (isIP(host) === 4) {
    for (const [pattern, reason] of PRIVATE_V4) if (pattern.test(host)) return reason
    return null
  }
  if (isIP(host) === 6) {
    if (/^f[cd][0-9a-f]{2}:/.test(host)) return 'unique-local'
    if (/^fe[89ab][0-9a-f]:/.test(host)) return 'link-local'
    if (/^ff[0-9a-f]{2}:/.test(host)) return 'multicast'
    return null
  }
  return null
}

/**
 * Rejects endpoints that could reach the database, the cloud metadata service
 * or an internal admin panel.
 *
 * The checks are deliberately split, because the old "production only" gate
 * made every staging and preview deployment an open SSRF pivot:
 *
 *  - a *literal* private address, or a hostname that is private by name, is
 *    always refused — there is no legitimate webhook target there;
 *  - resolving a public-looking name and checking where it points, plus the
 *    https requirement, applies in production, where a tunnel or a public name
 *    is always available.
 *
 * A developer who genuinely needs a local receiver opts in explicitly with
 * `ALLOW_PRIVATE_WEBHOOKS=1` rather than by not setting NODE_ENV.
 */
export async function assertPublicUrl(rawUrl: string): Promise<PinnedTarget> {
  let url: URL
  try {
    url = new URL(rawUrl)
  } catch {
    throw badRequest('That endpoint URL could not be parsed')
  }
  if (url.username || url.password) throw badRequest('Credentials in the endpoint URL are not supported')

  const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase()
  const privateByName =
    BLOCKED_HOSTNAMES.has(host) || host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.local')
  const literal = classifyAddress(host)

  if (!env.allowPrivateWebhooks && (privateByName || literal)) {
    throw badRequest(
      literal ? `That endpoint resolves to a ${literal} address` : 'That endpoint points at a private host',
    )
  }

  const ipVersion = isIP(host)
  if (ipVersion === 4 || ipVersion === 6) {
    return { url, address: host, family: ipVersion }
  }

  let resolved: { address: string; family: number }[]
  try {
    resolved = await lookup(host, { all: true, verbatim: true })
  } catch {
    throw badRequest(`The host "${host}" could not be resolved`)
  }
  if (resolved.length === 0) {
    throw badRequest(`The host "${host}" could not be resolved`)
  }
  // Every answer must be public: a mixed A/AAAA set is how DNS rebinding hides.
  if (!env.allowPrivateWebhooks) {
    for (const entry of resolved) {
      const reason = classifyAddress(entry.address)
      if (reason) throw badRequest(`The host "${host}" resolves to a ${reason} address`)
    }
  }

  const first = resolved[0]!
  const family: 4 | 6 = first.family === 6 || isIP(first.address) === 6 ? 6 : 4
  return { url, address: first.address, family }
}

/** Full policy: scheme, credentials, and destination. */
export async function assertUsableUrl(rawUrl: string): Promise<PinnedTarget> {
  let url: URL
  try {
    url = new URL(rawUrl)
  } catch {
    throw badRequest('That endpoint URL could not be parsed')
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && !env.isProd)) {
    throw badRequest('Webhook endpoints must use https')
  }
  return assertPublicUrl(rawUrl)
}

export interface PinnedFetchResult {
  ok: boolean
  status: number
  text: () => Promise<string>
  json: () => Promise<unknown>
}

/**
 * Outbound HTTP/HTTPS fetch pinned to the exact IP address validated by the
 * SSRF guard. Eliminates the DNS-rebinding TOCTOU window between `lookup()`
 * and opening the TCP socket, rejects 3xx redirects, enforces TLS SNI/cert
 * verification against the original hostname, and caps response body size.
 */
export async function pinnedFetch(
  rawUrl: string,
  options: {
    method?: string
    headers?: Record<string, string>
    body?: string | URLSearchParams
    timeoutMs?: number
    maxResponseBytes?: number
    allowLocalhostInDev?: boolean
  } = {},
): Promise<PinnedFetchResult> {
  const parsed = new URL(rawUrl)
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase()
  const isDevLocalhost =
    Boolean(options.allowLocalhostInDev) &&
    !env.isProd &&
    (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
    (host === 'localhost' || host === '127.0.0.1' || host === '::1')

  let target: PinnedTarget
  if (isDevLocalhost) {
    const family: 4 | 6 = host === '::1' ? 6 : 4
    target = { url: parsed, address: host === 'localhost' ? '127.0.0.1' : host, family }
  } else {
    target = await assertUsableUrl(rawUrl)
  }

  const method = (options.method ?? 'GET').toUpperCase()
  const timeoutMs = options.timeoutMs ?? 10_000
  const maxResponseBytes = options.maxResponseBytes ?? 1_048_576
  const payload = options.body instanceof URLSearchParams ? options.body.toString() : options.body
  const headers: Record<string, string> = { ...(options.headers ?? {}) }
  if (payload !== undefined && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-length')) {
    headers['Content-Length'] = String(Buffer.byteLength(payload))
  }

  const isHttps = target.url.protocol === 'https:'
  const transport = isHttps ? https : http

  const { status, body } = await new Promise<{ status: number; body: Buffer }>((resolve, reject) => {
    let settled = false
    const done = (fn: () => void) => {
      if (settled) return
      settled = true
      fn()
    }

    const req = transport.request(
      {
        protocol: target.url.protocol,
        hostname: target.url.hostname.replace(/^\[|\]$/g, ''),
        port: target.url.port ? Number(target.url.port) : isHttps ? 443 : 80,
        path: `${target.url.pathname}${target.url.search}`,
        method,
        headers,
        timeout: timeoutMs,
        // Pin DNS resolution to the already-validated IP so no second DNS query
        // can rebind the hostname to a private or metadata address.
        lookup: ((_hostname: string, opts: unknown, cb?: unknown) => {
          const callback = (typeof opts === 'function' ? opts : cb) as (
            err: Error | null,
            address: string | { address: string; family: number }[],
            family?: number,
          ) => void
          const all = typeof opts === 'object' && opts !== null && (opts as { all?: boolean }).all === true
          if (all) {
            callback(null, [{ address: target.address, family: target.family }])
          } else {
            callback(null, target.address, target.family)
          }
        }) as unknown as LookupFunction,
        ...(isHttps && isIP(host) === 0 ? { servername: host } : {}),
      },
      (res) => {
        const statusCode = res.statusCode ?? 0
        if (statusCode >= 300 && statusCode < 400) {
          res.resume()
          done(() => reject(new Error(`Redirects are not allowed (HTTP ${statusCode})`)))
          return
        }
        const chunks: Buffer[] = []
        let total = 0
        res.on('data', (chunk: Buffer | string) => {
          const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk
          total += buf.byteLength
          if (total > maxResponseBytes) {
            req.destroy()
            done(() => reject(new Error(`Response exceeded maximum size of ${maxResponseBytes} bytes`)))
            return
          }
          chunks.push(buf)
        })
        res.on('end', () => {
          done(() => resolve({ status: statusCode, body: Buffer.concat(chunks) }))
        })
        res.on('error', (err) => done(() => reject(err)))
      },
    )

    req.on('timeout', () => {
      req.destroy()
      done(() => reject(new Error(`Outbound request timed out after ${timeoutMs}ms`)))
    })
    req.on('error', (err) => done(() => reject(err)))
    if (payload !== undefined) req.write(payload)
    req.end()
  })

  const textValue = body.toString('utf8')
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => textValue,
    json: async () => JSON.parse(textValue) as unknown,
  }
}
