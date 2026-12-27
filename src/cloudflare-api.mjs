import { randomBytes } from 'node:crypto'

const API = 'https://api.cloudflare.com/client/v4'

export const DEFAULT_HOSTNAME_PREFIX = 'orca'

/**
 * Common first-label service names that should never be hijacked by Orca's tunnel.
 * Users can still pick any custom Orca subdomain (e.g. `orca`, `orca-ide`, `remote-orca`).
 */
export const RESERVED_SERVICE_LABELS = new Set([
  'ha',
  'homeassistant',
  'home-assistant',
  'hass',
  'mail',
  'smtp',
  'imap',
  'pop',
  'pop3',
  'webmail',
  'ftp',
  'vpn',
  'www',
  'ns',
  'ns1',
  'ns2',
  'mx'
])

/** Raised when a requested hostname conflicts with another service, DNS record, or tunnel route. */
export class HostnameConflictError extends Error {
  constructor(message, { hostname = null, suggestedHostname = null, reason = 'conflict', conflictingTunnel = null } = {}) {
    super(message)
    this.name = 'HostnameConflictError'
    this.hostname = hostname
    this.suggestedHostname = suggestedHostname
    this.reason = reason
    this.conflictingTunnel = conflictingTunnel
  }
}

export function normalizeHostnamePrefix(value) {
  const raw = String(value ?? '').trim().toLowerCase()
  if (!raw) return DEFAULT_HOSTNAME_PREFIX
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(raw)) {
    throw new Error('Hostname prefix must be a valid DNS label (letters, digits and hyphens, for example "orca").')
  }
  if (RESERVED_SERVICE_LABELS.has(raw)) {
    throw new Error(`"${raw}" is reserved for other services. Use a dedicated Orca prefix such as "${DEFAULT_HOSTNAME_PREFIX}".`)
  }
  return raw
}

export function parseProtectedHostnames(value) {
  const out = new Set()
  const items = Array.isArray(value) ? value : String(value ?? '').split(/[\s,;]+/)
  for (const item of items) {
    const trimmed = String(item ?? '').trim().toLowerCase().replace(/\.$/, '')
    if (trimmed) out.add(trimmed)
  }
  return out
}

export function suggestOrcaHostname(hostnameOrDomain, prefix = DEFAULT_HOSTNAME_PREFIX, zoneName = null) {
  const safePrefix = (() => {
    try {
      return normalizeHostnamePrefix(prefix)
    } catch {
      return DEFAULT_HOSTNAME_PREFIX
    }
  })()
  if (zoneName) return `${safePrefix}.${String(zoneName).trim().toLowerCase().replace(/\.$/, '')}`
  const clean = String(hostnameOrDomain ?? '').trim().toLowerCase().replace(/\.$/, '')
  const labels = clean.split('.').filter(Boolean)
  if (labels.length <= 2) return `${safePrefix}.${clean}`
  return `${safePrefix}.${labels.slice(1).join('.')}`
}

/**
 * Ensures the hostname is dedicated to Orca and does not collide with reserved service labels,
 * user-protected hostnames, or a bare zone apex.
 */
export function validateDedicatedOrcaHostname(hostname, { zoneName = null, prefix = DEFAULT_HOSTNAME_PREFIX, protectedHostnames = '' } = {}) {
  const normalized = normalizeHostname(hostname)
  const safePrefix = normalizeHostnamePrefix(prefix)
  const cleanZone = zoneName ? String(zoneName).trim().toLowerCase().replace(/\.$/, '') : null
  const suggestedHostname = suggestOrcaHostname(normalized, safePrefix, cleanZone)
  const protectedSet = parseProtectedHostnames(protectedHostnames)

  if (protectedSet.has(normalized)) {
    throw new HostnameConflictError(
      `${normalized} is in your protected hostnames list and cannot be published by Orca. Use a dedicated hostname such as ${suggestedHostname}.`,
      { hostname: normalized, suggestedHostname, reason: 'protected' }
    )
  }
  if (cleanZone && normalized === cleanZone) {
    throw new HostnameConflictError(
      `Use a dedicated subdomain for Orca instead of the root domain ${cleanZone} (for example ${suggestedHostname}).`,
      { hostname: normalized, suggestedHostname, reason: 'apex' }
    )
  }
  const firstLabel = normalized.split('.')[0]
  if (RESERVED_SERVICE_LABELS.has(firstLabel)) {
    throw new HostnameConflictError(
      `${normalized} uses a hostname prefix ("${firstLabel}") commonly reserved for another service. Use a dedicated Orca hostname such as ${suggestedHostname}.`,
      { hostname: normalized, suggestedHostname, reason: 'reserved-service' }
    )
  }
  return normalized
}

/**
 * Resolves user input into a dedicated Orca hostname. If the user enters their bare zone apex
 * (e.g. `example.com`), automatically prefixes it with `<prefix>.` (default `orca.example.com`).
 */
export function resolveDedicatedOrcaHostname(value, { zoneName = null, prefix = DEFAULT_HOSTNAME_PREFIX, protectedHostnames = '' } = {}) {
  const normalized = normalizeHostname(value)
  const safePrefix = normalizeHostnamePrefix(prefix)
  const cleanZone = zoneName ? String(zoneName).trim().toLowerCase().replace(/\.$/, '') : null
  const candidate = cleanZone && normalized === cleanZone ? `${safePrefix}.${cleanZone}` : normalized
  return validateDedicatedOrcaHostname(candidate, { zoneName: cleanZone, prefix: safePrefix, protectedHostnames })
}

export function createCloudflareClient(apiToken, fetchImpl = fetch) {
  return async function request(method, path, body) {
    const response = await fetchImpl(`${API}${path}`, {
      method,
      headers: { Authorization: `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body)
    })
    const payload = await response.json().catch(() => null)
    if (!response.ok || payload?.success !== true) {
      const message =
        payload?.errors?.map((error) => error.message).filter(Boolean).join('; ') ||
        `Cloudflare API returned HTTP ${response.status}`
      throw new Error(`${message} (${method} ${path.split('?')[0]})`)
    }
    return payload.result
  }
}

/** Turns Cloudflare's authorization errors into "the token is missing <permission>". */
async function needs(promise, permission) {
  try {
    return await promise
  } catch (error) {
    if (/authentication|unauthori[sz]ed|forbidden|permission|not authorized|10000|9109/i.test(error.message)) {
      throw new Error(`Your token is missing the "${permission}" permission. Edit the token in Cloudflare (My Profile → API Tokens) to add it, then try again.`)
    }
    throw error
  }
}

/**
 * One-click token link for "Tunnel on your domain". Cloudflare silently drops keys it does not
 * know on user-token links, so the panel also asks the person to check the summary, and the
 * pre-flight checks name any permission that is still missing.
 */
export const TUNNEL_TOKEN_TEMPLATE_URL =
  'https://dash.cloudflare.com/profile/api-tokens?' +
  new URLSearchParams({
    permissionGroupKeys: JSON.stringify([
      { key: 'cloudflare_tunnel', type: 'edit' },
      { key: 'dns', type: 'edit' },
      { key: 'zone', type: 'read' }
    ]),
    accountId: '*',
    zoneId: 'all',
    name: 'Orca tunnel setup'
  }).toString()

/**
 * A tunnel token copied from the Cloudflare dashboard (the value after `--token` in the
 * connector install command): base64 JSON { a: accountTag, t: tunnelId, s: secret }.
 */
export function parseTunnelToken(value) {
  // Accept the bare token or a whole pasted command (`cloudflared service install <token>`,
  // `cloudflared tunnel run --token <token>`, with or without sudo).
  const words = String(value ?? '').trim().split(/\s+/).filter(Boolean).reverse()
  for (const word of words) {
    try {
      const decoded = JSON.parse(Buffer.from(word, 'base64').toString('utf8'))
      if (typeof decoded?.a === 'string' && typeof decoded?.t === 'string' && typeof decoded?.s === 'string') {
        return { token: word, accountId: decoded.a, tunnelId: decoded.t }
      }
    } catch {
      // Not this word.
    }
  }
  throw new Error('That is not a Cloudflare Tunnel token. Copy the token from the tunnel\'s install command (the long value after --token), or paste the whole command.')
}

/** Lower-cased hostname without scheme, port or path. Throws on anything else. */
export function normalizeHostname(value) {
  const raw = String(value ?? '').trim().toLowerCase().replace(/\.$/, '')
  let url
  try {
    url = new URL(`https://${raw}`)
  } catch {
    url = null
  }
  if (!url || url.hostname !== raw || !raw.includes('.') || /^[\d.]+$/.test(raw)) {
    throw new Error('Enter a hostname such as orca.example.com (no https://, port or path).')
  }
  return raw
}

/** Most specific first: a.b.example.com → [a.b.example.com, b.example.com, example.com]. */
export function zoneCandidates(hostname) {
  const labels = hostname.split('.')
  const out = []
  for (let i = 0; i < labels.length - 1; i += 1) out.push(labels.slice(i).join('.'))
  return out
}

export async function findZone(request, hostname) {
  for (const name of zoneCandidates(hostname)) {
    const zones = await request('GET', `/zones?name=${encodeURIComponent(name)}&per_page=5`)
    const zone = Array.isArray(zones) ? zones.find((item) => item.name === name) : null
    if (zone) return zone
  }
  throw new Error(
    `No Cloudflare zone for ${hostname} is visible to this token. Add the domain to your Cloudflare account (the Free plan works) and give the token Zone:Read for it.`
  )
}

export function tunnelIngress(hostname, port) {
  return {
    config: {
      ingress: [
        { hostname, service: `http://127.0.0.1:${port}`, originRequest: {} },
        { service: 'http_status:404' }
      ]
    }
  }
}

function extractTunnelIdFromCname(content) {
  const match = /^([a-z0-9-]+)\.cfargotunnel\.com\.?$/i.exec(String(content ?? '').trim())
  return match ? match[1].toLowerCase() : null
}

export async function listActiveTunnels(request, accountId) {
  const list = await request('GET', `/accounts/${accountId}/cfd_tunnel?is_deleted=false&per_page=100`)
  return Array.isArray(list) ? list : []
}

async function findTunnelByName(request, accountId, name) {
  const existing = await request(
    'GET',
    `/accounts/${accountId}/cfd_tunnel?name=${encodeURIComponent(name)}&is_deleted=false`
  )
  return Array.isArray(existing) ? existing.find((item) => item.name === name) ?? null : null
}

async function findOrCreateTunnel(request, accountId, name, existingTunnel = null) {
  const match = existingTunnel ?? (await findTunnelByName(request, accountId, name))
  if (match) return match
  return request('POST', `/accounts/${accountId}/cfd_tunnel`, {
    name,
    config_src: 'cloudflare',
    tunnel_secret: randomBytes(32).toString('base64')
  })
}

/**
 * Checks in read-only mode whether `hostname` is already published by any other tunnel's ingress
 * routes or already claimed by an existing DNS record (including locally managed tunnels whose
 * routes only appear as `<tunnelId>.cfargotunnel.com` CNAMEs).
 */
export async function checkHostnameConflicts({ request, accountId, zoneId, hostname, ownTunnelId = null, suggestedHostname = null }) {
  const normalized = normalizeHostname(hostname)
  const ownId = ownTunnelId ? String(ownTunnelId).toLowerCase() : null
  const tunnels = await listActiveTunnels(request, accountId)
  const tunnelById = new Map(tunnels.filter((item) => item?.id).map((item) => [String(item.id).toLowerCase(), item]))

  // 1. Check remotely managed ingress rules on every other active tunnel in the account.
  for (const other of tunnels) {
    if (!other?.id || String(other.id).toLowerCase() === ownId) continue
    if (other.remote_config === false) continue
    const cfg = await request('GET', `/accounts/${accountId}/cfd_tunnel/${other.id}/configurations`).catch(() => null)
    const ingress = Array.isArray(cfg?.config?.ingress) ? cfg.config.ingress : []
    const collision = ingress.find((rule) => typeof rule?.hostname === 'string' && rule.hostname.trim().toLowerCase() === normalized)
    if (collision) {
      throw new HostnameConflictError(
        `${normalized} is already published in a route on another Cloudflare Tunnel ("${other.name}"). Choose a dedicated Orca hostname${suggestedHostname ? ` such as ${suggestedHostname}` : ''}.`,
        {
          hostname: normalized,
          suggestedHostname,
          reason: 'tunnel-route',
          conflictingTunnel: { id: other.id, name: other.name }
        }
      )
    }
  }

  // 2. Check DNS records for the hostname so we never hijack another tunnel (including local-config tunnels).
  const records = await request('GET', `/zones/${zoneId}/dns_records?name=${encodeURIComponent(normalized)}`)
  const current = Array.isArray(records) ? records : []
  if (current.length === 0) return { ok: true }

  for (const item of current) {
    if (item.type === 'CNAME') {
      const targetTunnelId = extractTunnelIdFromCname(item.content)
      if (targetTunnelId && (!ownId || targetTunnelId !== ownId)) {
        const other = tunnelById.get(targetTunnelId)
        throw new HostnameConflictError(
          `${normalized} already points to another Cloudflare Tunnel${other?.name ? ` ("${other.name}")` : ''}. Choose a dedicated Orca hostname${suggestedHostname ? ` such as ${suggestedHostname}` : ''} so existing services are not disrupted.`,
          {
            hostname: normalized,
            suggestedHostname,
            reason: 'dns-other-tunnel',
            conflictingTunnel: other ? { id: other.id, name: other.name } : { id: targetTunnelId, name: null }
          }
        )
      }
    }
  }

  const ownTarget = ownId ? `${ownId}.cfargotunnel.com` : null
  const isOnlyOwnTunnel =
    Boolean(ownTarget) &&
    current.length === 1 &&
    current[0].type === 'CNAME' &&
    String(current[0].content ?? '').trim().toLowerCase() === ownTarget
  if (!isOnlyOwnTunnel) {
    throw new HostnameConflictError(
      `${normalized} already has a DNS record that is not this Orca tunnel. Pick an unused hostname${suggestedHostname ? ` such as ${suggestedHostname}` : ''} so nothing existing is overwritten.`,
      { hostname: normalized, suggestedHostname, reason: 'dns-record' }
    )
  }
  return { ok: true }
}

async function ensureDnsRecord(request, zoneId, hostname, tunnelId, { suggestedHostname = null } = {}) {
  const target = `${tunnelId}.cfargotunnel.com`
  const records = await request('GET', `/zones/${zoneId}/dns_records?name=${encodeURIComponent(hostname)}`)
  const record = {
    type: 'CNAME',
    name: hostname,
    content: target,
    proxied: true,
    ttl: 1,
    comment: 'Orca Cloudflare Relay plugin'
  }
  const current = Array.isArray(records) ? records : []
  if (current.length === 0) {
    await request('POST', `/zones/${zoneId}/dns_records`, record)
    return
  }
  const otherTunnelRecord = current.find((item) => {
    if (item.type !== 'CNAME') return false
    const existingTargetId = extractTunnelIdFromCname(item.content)
    return existingTargetId && existingTargetId !== String(tunnelId).toLowerCase()
  })
  if (otherTunnelRecord) {
    throw new HostnameConflictError(
      `${hostname} already has a DNS record pointing to another Cloudflare Tunnel. Pick a dedicated Orca hostname${suggestedHostname ? ` such as ${suggestedHostname}` : ''} so nothing existing is overwritten.`,
      { hostname, suggestedHostname, reason: 'dns-other-tunnel' }
    )
  }
  // Only reuse a CNAME that already points to THIS exact tunnel — never hijack another tunnel's CNAME.
  const ours = current.find(
    (item) => item.type === 'CNAME' && String(item.content ?? '').trim().toLowerCase() === target.toLowerCase()
  )
  if (!ours || current.length > 1) {
    throw new HostnameConflictError(
      `${hostname} already has a DNS record that is not this Orca tunnel. Pick an unused hostname${suggestedHostname ? ` such as ${suggestedHostname}` : ''} so nothing existing is overwritten.`,
      { hostname, suggestedHostname, reason: 'dns-record' }
    )
  }
  if (ours.proxied !== true) {
    await request('PUT', `/zones/${zoneId}/dns_records/${ours.id}`, record)
  }
}

/**
 * Creates (or reuses) a remotely managed Cloudflare Tunnel that forwards a dedicated Orca
 * hostname to the desktop's local Orca WebSocket port, points DNS at it, and returns its run token.
 * Everything used is available on Cloudflare's Free plan.
 */
export async function provisionNamedTunnel({
  request,
  hostname,
  tunnelName,
  port,
  hostnamePrefix = DEFAULT_HOSTNAME_PREFIX,
  protectedHostnames = ''
}) {
  const inputHostname = normalizeHostname(hostname)
  const zone = await findZone(request, inputHostname)
  const resolvedHostname = resolveDedicatedOrcaHostname(inputHostname, {
    zoneName: zone.name,
    prefix: hostnamePrefix,
    protectedHostnames
  })
  const suggestedHostname = suggestOrcaHostname(resolvedHostname, hostnamePrefix, zone.name)
  const accountId = zone.account?.id
  if (!accountId) throw new Error('Cloudflare did not report the account that owns this zone.')
  // Pre-flight with read-only calls, so a token missing a permission fails before anything is created.
  await needs(request('GET', `/accounts/${accountId}/cfd_tunnel?per_page=1`), 'Account · Cloudflare Tunnel · Edit')
  await needs(request('GET', `/zones/${zone.id}/dns_records?per_page=1`), 'Zone · DNS · Edit')
  // Check existing routes & DNS conflicts before creating or modifying anything on Cloudflare.
  const existingTunnel = await needs(findTunnelByName(request, accountId, tunnelName), 'Account · Cloudflare Tunnel · Edit')
  await checkHostnameConflicts({
    request,
    accountId,
    zoneId: zone.id,
    hostname: resolvedHostname,
    ownTunnelId: existingTunnel?.id ?? null,
    suggestedHostname
  })
  const tunnel = await needs(findOrCreateTunnel(request, accountId, tunnelName, existingTunnel), 'Account · Cloudflare Tunnel · Edit')
  await needs(ensureDnsRecord(request, zone.id, resolvedHostname, tunnel.id, { suggestedHostname }), 'Zone · DNS · Edit')
  await request('PUT', `/accounts/${accountId}/cfd_tunnel/${tunnel.id}/configurations`, tunnelIngress(resolvedHostname, port))
  const token = await request('GET', `/accounts/${accountId}/cfd_tunnel/${tunnel.id}/token`)
  if (typeof token !== 'string' || !token) throw new Error('Cloudflare returned no tunnel token.')
  return { accountId, zoneId: zone.id, zoneName: zone.name, tunnelId: tunnel.id, tunnelName, hostname: resolvedHostname, token }
}

/**
 * Read-only inspection of the Orca tunnel's remotely configured hostname routes and their DNS
 * CNAME targets, so the user can review and confirm before cleaning up a conflicting route.
 */
export async function inspectNamedTunnelRoutes({ request, accountId, zoneId = null, tunnelId = null, tunnelName = null }) {
  const tunnels = await listActiveTunnels(request, accountId)
  const tunnelById = new Map(tunnels.filter((item) => item?.id).map((item) => [String(item.id).toLowerCase(), item]))
  const orcaTunnel =
    (tunnelId ? tunnels.find((item) => item.id === tunnelId) : null) ??
    (tunnelName ? tunnels.find((item) => item.name === tunnelName) : null) ??
    null
  const otherTunnels = tunnels
    .filter((item) => item?.id && item.id !== orcaTunnel?.id)
    .map((item) => ({ id: item.id, name: item.name, remoteConfig: item.remote_config !== false }))
  if (!orcaTunnel) {
    return { found: false, tunnel: null, routes: [], otherTunnels }
  }
  const cfg = await request('GET', `/accounts/${accountId}/cfd_tunnel/${orcaTunnel.id}/configurations`).catch(() => null)
  const ingress = Array.isArray(cfg?.config?.ingress) ? cfg.config.ingress : []
  const routes = []
  for (const rule of ingress) {
    if (typeof rule?.hostname !== 'string' || !rule.hostname.trim()) continue
    const host = rule.hostname.trim().toLowerCase()
    let effectiveZoneId = zoneId
    if (!effectiveZoneId) {
      const z = await findZone(request, host).catch(() => null)
      effectiveZoneId = z?.id ?? null
    }
    let dns = null
    if (effectiveZoneId) {
      const records = await request('GET', `/zones/${effectiveZoneId}/dns_records?name=${encodeURIComponent(host)}`).catch(() => [])
      const cname = (Array.isArray(records) ? records : []).find((item) => item.type === 'CNAME')
      if (cname) {
        const targetId = extractTunnelIdFromCname(cname.content)
        const targetTunnel = targetId ? tunnelById.get(targetId) : null
        dns = {
          recordId: cname.id,
          type: cname.type,
          content: cname.content,
          pointsToThisTunnel: targetId === String(orcaTunnel.id).toLowerCase(),
          targetTunnelId: targetId,
          targetTunnelName: targetTunnel?.name ?? null
        }
      }
    }
    routes.push({
      hostname: host,
      service: rule.service ?? null,
      isReservedService: RESERVED_SERVICE_LABELS.has(host.split('.')[0]),
      dns
    })
  }
  return {
    found: true,
    tunnel: { id: orcaTunnel.id, name: orcaTunnel.name, remoteConfig: orcaTunnel.remote_config !== false },
    routes,
    otherTunnels
  }
}

/**
 * Removes a single hostname route from the Orca tunnel only (never touching any other tunnel's
 * configuration). Optionally restores or deletes the hostname's DNS CNAME ONLY if that CNAME
 * currently points at the Orca tunnel.
 */
export async function removeTunnelHostnameRoute({
  request,
  accountId,
  zoneId = null,
  tunnelId = null,
  tunnelName = null,
  hostname,
  dnsAction = 'leave',
  restoreDnsToTunnelId = null
}) {
  const targetHostname = normalizeHostname(hostname)
  if (!['leave', 'restore', 'delete'].includes(dnsAction)) {
    throw new Error(`Unsupported DNS cleanup action: ${dnsAction}`)
  }
  const tunnels = await listActiveTunnels(request, accountId)
  const orcaTunnel =
    (tunnelId ? tunnels.find((item) => item.id === tunnelId) : null) ??
    (tunnelName ? tunnels.find((item) => item.name === tunnelName) : null) ??
    null
  if (!orcaTunnel) {
    throw new Error(`Orca tunnel ${tunnelName || tunnelId || ''} was not found in this Cloudflare account.`.trim())
  }
  if (tunnelName && orcaTunnel.name !== tunnelName) {
    throw new Error(`Refusing to modify tunnel "${orcaTunnel.name}" because it does not match the configured Orca tunnel "${tunnelName}".`)
  }
  if (orcaTunnel.remote_config === false) {
    throw new Error(`Refusing to modify locally configured tunnel "${orcaTunnel.name}".`)
  }

  let restoreTarget = null
  if (dnsAction === 'restore') {
    const wantedId = String(restoreDnsToTunnelId ?? '').trim()
    if (!wantedId || wantedId.toLowerCase() === String(orcaTunnel.id).toLowerCase()) {
      throw new Error('Choose a different target tunnel to restore the DNS CNAME to.')
    }
    restoreTarget = tunnels.find((item) => String(item.id).toLowerCase() === wantedId.toLowerCase())
    if (!restoreTarget) {
      throw new Error('The selected target tunnel for DNS restoration was not found in this Cloudflare account.')
    }
  }

  const current = await request('GET', `/accounts/${accountId}/cfd_tunnel/${orcaTunnel.id}/configurations`)
  const currentConfig = current?.config && typeof current.config === 'object' ? current.config : {}
  const currentIngress = Array.isArray(currentConfig.ingress) ? currentConfig.ingress : []
  const nextIngress = currentIngress.filter(
    (rule) => !(typeof rule?.hostname === 'string' && rule.hostname.trim().toLowerCase() === targetHostname)
  )
  const removedCount = currentIngress.length - nextIngress.length
  const hasCatchAll = nextIngress.some((rule) => !rule?.hostname && typeof rule?.service === 'string')
  if (!hasCatchAll) nextIngress.push({ service: 'http_status:404' })

  if (removedCount > 0) {
    await request('PUT', `/accounts/${accountId}/cfd_tunnel/${orcaTunnel.id}/configurations`, {
      config: { ...currentConfig, ingress: nextIngress }
    })
  }

  let effectiveZoneId = zoneId
  if (!effectiveZoneId) {
    const z = await findZone(request, targetHostname).catch(() => null)
    effectiveZoneId = z?.id ?? null
  }
  const ownTarget = `${orcaTunnel.id}.cfargotunnel.com`.toLowerCase()
  let dnsStatus = 'unchanged'
  if (effectiveZoneId) {
    const records = await request('GET', `/zones/${effectiveZoneId}/dns_records?name=${encodeURIComponent(targetHostname)}`).catch(() => [])
    const matching = (Array.isArray(records) ? records : []).filter(
      (item) => item.type === 'CNAME' && String(item.content ?? '').trim().toLowerCase() === ownTarget
    )
    if (matching.length === 0) {
      dnsStatus = 'not-pointing-to-orca'
    } else if (dnsAction === 'leave') {
      dnsStatus = 'still-points-to-orca'
    } else if (dnsAction === 'delete') {
      for (const rec of matching) {
        await request('DELETE', `/zones/${effectiveZoneId}/dns_records/${rec.id}`)
      }
      dnsStatus = 'deleted'
    } else if (dnsAction === 'restore' && restoreTarget) {
      const restoredContent = `${restoreTarget.id}.cfargotunnel.com`
      for (const rec of matching) {
        await request('PUT', `/zones/${effectiveZoneId}/dns_records/${rec.id}`, {
          type: 'CNAME',
          name: targetHostname,
          content: restoredContent,
          proxied: rec.proxied !== false,
          ttl: rec.ttl ?? 1
        })
      }
      dnsStatus = `restored-to:${restoreTarget.name}`
    }
  }

  const remainingRoutes = nextIngress
    .filter((rule) => typeof rule?.hostname === 'string' && rule.hostname.trim())
    .map((rule) => rule.hostname.trim().toLowerCase())

  return {
    tunnelId: orcaTunnel.id,
    tunnelName: orcaTunnel.name,
    removedHostname: targetHostname,
    removedCount,
    remainingRoutes,
    dnsStatus
  }
}

/** Re-points an existing tunnel at a new local port (Orca can move to a fallback port). */
export async function updateTunnelPort({ request, accountId, tunnelId, hostname, port }) {
  await request('PUT', `/accounts/${accountId}/cfd_tunnel/${tunnelId}/configurations`, tunnelIngress(hostname, port))
}

/** Removes the DNS record (only if it still points at this tunnel) and deletes the tunnel. */
export async function deleteNamedTunnel({ request, accountId, zoneId, tunnelId, hostname }) {
  const records = await request('GET', `/zones/${zoneId}/dns_records?name=${encodeURIComponent(hostname)}`)
  for (const record of Array.isArray(records) ? records : []) {
    if (record.type === 'CNAME' && record.content === `${tunnelId}.cfargotunnel.com`) {
      await request('DELETE', `/zones/${zoneId}/dns_records/${record.id}`)
    }
  }
  await request('DELETE', `/accounts/${accountId}/cfd_tunnel/${tunnelId}/connections`).catch(() => {})
  await request('DELETE', `/accounts/${accountId}/cfd_tunnel/${tunnelId}`)
}

/**
 * Whether a token still works, without changing anything. Tokens made from the plugin's link are
 * user tokens; account-owned tokens verify under their account.
 */
export async function verifyCloudflareToken(request, accountId) {
  let lastError = null
  let accountIds = accountId ? [accountId] : []
  if (!accountId) {
    // Account-owned tokens verify under their account; find it when we do not know it yet.
    const accounts = await request('GET', '/accounts?per_page=50').catch(() => [])
    accountIds = Array.isArray(accounts) ? accounts.map((account) => account.id) : []
  }
  for (const path of ['/user/tokens/verify', ...accountIds.map((id) => `/accounts/${id}/tokens/verify`)]) {
    try {
      const result = await request('GET', path)
      return { valid: result?.status === 'active', status: result?.status ?? 'unknown', expiresOn: result?.expires_on ?? null }
    } catch (error) {
      lastError = error
    }
  }
  return { valid: false, status: 'invalid', error: lastError?.message ?? 'Cloudflare rejected the token.' }
}
