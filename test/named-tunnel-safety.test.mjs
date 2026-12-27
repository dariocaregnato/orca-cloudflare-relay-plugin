import assert from 'node:assert/strict'
import test from 'node:test'
import { assertStrictJson } from './strict-json.mjs'
import activate, { deactivate } from '../src/main.mjs'
import {
  HostnameConflictError,
  createCloudflareClient,
  inspectNamedTunnelRoutes,
  provisionNamedTunnel,
  removeTunnelHostnameRoute,
  resolveDedicatedOrcaHostname,
  validateDedicatedOrcaHostname
} from '../src/cloudflare-api.mjs'

function mockCloudflare({
  zone = { id: 'zone1', name: 'example.com', account: { id: 'acct1' } },
  tunnels = [],
  configs = {},
  dnsByHost = {}
} = {}) {
  const calls = []
  const state = {
    tunnels: structuredClone(tunnels),
    configs: structuredClone(configs),
    dnsByHost: structuredClone(dnsByHost)
  }

  const fetchImpl = async (url, init = {}) => {
    const path = url.replace('https://api.cloudflare.com/client/v4', '')
    const method = init.method || 'GET'
    const body = init.body ? JSON.parse(init.body) : undefined
    calls.push({ method, path, body })

    const ok = (result) => new Response(JSON.stringify({ success: true, result }), { status: 200 })

    if (method === 'GET' && path.startsWith('/zones?')) {
      const name = new URL(url).searchParams.get('name')
      return ok(name === zone.name ? [zone] : [])
    }
    if (method === 'GET' && path.startsWith(`/accounts/${zone.account.id}/cfd_tunnel?`)) {
      const name = new URL(url).searchParams.get('name')
      const list = name ? state.tunnels.filter((t) => t.name === name) : state.tunnels
      return ok(list)
    }
    if (method === 'POST' && path === `/accounts/${zone.account.id}/cfd_tunnel`) {
      const created = { id: 'orca-tun-new', name: body.name, remote_config: true }
      state.tunnels.push(created)
      return ok(created)
    }
    const cfgMatch = path.match(/^\/accounts\/[^/]+\/cfd_tunnel\/([^/]+)\/configurations$/)
    if (cfgMatch) {
      const tid = cfgMatch[1]
      if (method === 'GET') {
        if (!(tid in state.configs)) {
          return new Response(JSON.stringify({ success: false, errors: [{ message: 'no remote config' }] }), { status: 404 })
        }
        return ok(state.configs[tid])
      }
      if (method === 'PUT') {
        state.configs[tid] = body
        return ok(body)
      }
    }
    const tokenMatch = path.match(/^\/accounts\/[^/]+\/cfd_tunnel\/([^/]+)\/token$/)
    if (method === 'GET' && tokenMatch) {
      return ok('fake-run-token')
    }
    if (method === 'GET' && path.startsWith(`/zones/${zone.id}/dns_records?`)) {
      const name = new URL(url).searchParams.get('name')
      if (!name) return ok([])
      return ok(state.dnsByHost[name] ?? [])
    }
    if (method === 'POST' && path === `/zones/${zone.id}/dns_records`) {
      const rec = { id: `rec-${Date.now()}`, ...body }
      state.dnsByHost[body.name] = [...(state.dnsByHost[body.name] ?? []), rec]
      return ok(rec)
    }
    const dnsIdMatch = path.match(/^\/zones\/[^/]+\/dns_records\/([^/]+)$/)
    if (dnsIdMatch) {
      const id = dnsIdMatch[1]
      for (const [host, list] of Object.entries(state.dnsByHost)) {
        const idx = list.findIndex((r) => r.id === id)
        if (idx === -1) continue
        if (method === 'PUT') {
          list[idx] = { ...list[idx], ...body, id }
          return ok(list[idx])
        }
        if (method === 'DELETE') {
          list.splice(idx, 1)
          state.dnsByHost[host] = list
          return ok({ id })
        }
      }
    }
    return new Response(JSON.stringify({ success: false, errors: [{ message: `unexpected ${method} ${path}` }] }), { status: 400 })
  }

  return { calls, state, request: createCloudflareClient('super-secret-token-should-not-leak', fetchImpl) }
}

test('rejects reserved service hostnames like ha.example.com and suggests a dedicated Orca hostname', () => {
  assert.throws(
    () => validateDedicatedOrcaHostname('ha.example.com', { zoneName: 'example.com' }),
    (error) => {
      assert.ok(error instanceof HostnameConflictError)
      assert.equal(error.suggestedHostname, 'orca.example.com')
      assert.match(error.message, /orca\.example\.com/)
      return true
    }
  )
  assert.throws(
    () => validateDedicatedOrcaHostname('custom.example.com', { zoneName: 'example.com', protectedHostnames: 'custom.example.com, other.example.com' }),
    (error) => error instanceof HostnameConflictError && error.suggestedHostname === 'orca.example.com'
  )
})

test('expands a bare root domain to a dedicated configurable Orca subdomain', () => {
  assert.equal(resolveDedicatedOrcaHostname('example.com', { zoneName: 'example.com' }), 'orca.example.com')
  assert.equal(
    resolveDedicatedOrcaHostname('example.com', { zoneName: 'example.com', prefix: 'orca-ide' }),
    'orca-ide.example.com'
  )
  assert.equal(resolveDedicatedOrcaHostname('ide.example.com', { zoneName: 'example.com' }), 'ide.example.com')
})

test('blocks provisioning when another tunnel already publishes the hostname in its dashboard routes', async () => {
  const { calls, request } = mockCloudflare({
    tunnels: [
      { id: 'other-tun', name: 'other-service', remote_config: true },
      { id: 'orca-tun', name: 'orca-desktop', remote_config: true }
    ],
    configs: {
      'other-tun': {
        config: {
          ingress: [{ hostname: 'orca.example.com', service: 'http://127.0.0.1:8123' }, { service: 'http_status:404' }]
        }
      }
    }
  })

  await assert.rejects(
    provisionNamedTunnel({ request, hostname: 'orca.example.com', tunnelName: 'orca-desktop', port: 6768 }),
    (error) => error instanceof HostnameConflictError && /other-service/.test(error.message)
  )
  assert.equal(
    calls.some((call) => call.method === 'POST' || call.method === 'PUT' || call.method === 'DELETE'),
    false,
    'must not mutate Cloudflare when a conflict is detected'
  )
})

test('never overwrites a DNS CNAME belonging to another tunnel (e.g. locally configured homeassistant)', async () => {
  const { calls, state, request } = mockCloudflare({
    tunnels: [
      { id: 'ha-tun-111', name: 'homeassistant', remote_config: false },
      { id: 'orca-tun-222', name: 'orca-desktop', remote_config: true }
    ],
    dnsByHost: {
      'mybox.example.com': [
        { id: 'dns-ha', type: 'CNAME', name: 'mybox.example.com', content: 'ha-tun-111.cfargotunnel.com', proxied: true }
      ]
    }
  })

  await assert.rejects(
    provisionNamedTunnel({ request, hostname: 'mybox.example.com', tunnelName: 'orca-desktop', port: 6768 }),
    (error) => error instanceof HostnameConflictError && /homeassistant/.test(error.message)
  )
  assert.equal(state.dnsByHost['mybox.example.com'][0].content, 'ha-tun-111.cfargotunnel.com')
  assert.equal(calls.some((call) => call.method === 'PUT' || call.method === 'POST'), false)
})

test('provisions a dedicated orca.example.com route without touching homeassistant', async () => {
  const { calls, state, request } = mockCloudflare({
    tunnels: [
      { id: 'ha-tun-111', name: 'homeassistant', remote_config: false },
      { id: 'orca-tun-222', name: 'orca-desktop', remote_config: true }
    ],
    dnsByHost: {
      'ha.example.com': [
        { id: 'dns-ha', type: 'CNAME', name: 'ha.example.com', content: 'ha-tun-111.cfargotunnel.com', proxied: true }
      ]
    }
  })

  const result = await provisionNamedTunnel({
    request,
    hostname: 'example.com',
    tunnelName: 'orca-desktop',
    port: 6768
  })

  assert.equal(result.hostname, 'orca.example.com')
  assert.equal(result.tunnelId, 'orca-tun-222')
  assert.equal(state.configs['orca-tun-222'].config.ingress[0].hostname, 'orca.example.com')
  assert.equal(state.dnsByHost['orca.example.com'][0].content, 'orca-tun-222.cfargotunnel.com')
  assert.equal(state.dnsByHost['ha.example.com'][0].content, 'ha-tun-111.cfargotunnel.com')
  assert.equal(
    calls.some((call) => call.path.includes('ha-tun-111')),
    false,
    'homeassistant tunnel must never be queried or modified'
  )
})

test('inspects and cleans up ha.example.com from orca-desktop without touching homeassistant', async () => {
  const { calls, state, request } = mockCloudflare({
    tunnels: [
      { id: 'ha-tun-111', name: 'homeassistant', remote_config: false },
      { id: 'orca-tun-222', name: 'orca-desktop', remote_config: true }
    ],
    configs: {
      'orca-tun-222': {
        config: {
          ingress: [
            { hostname: 'ha.example.com', service: 'http://127.0.0.1:6768', originRequest: {} },
            { hostname: 'orca.example.com', service: 'http://127.0.0.1:6768', originRequest: {} },
            { service: 'http_status:404' }
          ]
        }
      }
    },
    dnsByHost: {
      'ha.example.com': [
        { id: 'dns-ha', type: 'CNAME', name: 'ha.example.com', content: 'orca-tun-222.cfargotunnel.com', proxied: true }
      ],
      'orca.example.com': [
        { id: 'dns-orca', type: 'CNAME', name: 'orca.example.com', content: 'orca-tun-222.cfargotunnel.com', proxied: true }
      ]
    }
  })

  // 1. Read-only inspection
  const inspection = await inspectNamedTunnelRoutes({
    request,
    accountId: 'acct1',
    zoneId: 'zone1',
    tunnelId: 'orca-tun-222',
    tunnelName: 'orca-desktop'
  })
  assert.equal(inspection.found, true)
  assert.equal(inspection.routes.length, 2)
  assert.equal(inspection.routes[0].hostname, 'ha.example.com')
  assert.equal(inspection.routes[0].isReservedService, true)
  assert.equal(inspection.routes[0].dns.pointsToThisTunnel, true)
  assert.deepEqual(inspection.otherTunnels, [{ id: 'ha-tun-111', name: 'homeassistant', remoteConfig: false }])
  assert.equal(calls.some((call) => call.method !== 'GET'), false, 'inspection must be strictly read-only')
  assert.equal(JSON.stringify(inspection).includes('super-secret-token'), false, 'must never expose tokens')

  // 2. Cleanup ha.example.com on orca-desktop and restore CNAME to homeassistant
  const cleaned = await removeTunnelHostnameRoute({
    request,
    accountId: 'acct1',
    zoneId: 'zone1',
    tunnelId: 'orca-tun-222',
    tunnelName: 'orca-desktop',
    hostname: 'ha.example.com',
    dnsAction: 'restore',
    restoreDnsToTunnelId: 'ha-tun-111'
  })

  assert.equal(cleaned.removedHostname, 'ha.example.com')
  assert.equal(cleaned.removedCount, 1)
  assert.deepEqual(cleaned.remainingRoutes, ['orca.example.com'])
  assert.equal(cleaned.dnsStatus, 'restored-to:homeassistant')
  assert.deepEqual(
    state.configs['orca-tun-222'].config.ingress.map((r) => r.hostname ?? r.service),
    ['orca.example.com', 'http_status:404']
  )
  assert.equal(state.dnsByHost['ha.example.com'][0].content, 'ha-tun-111.cfargotunnel.com')
  assert.equal(state.dnsByHost['orca.example.com'][0].content, 'orca-tun-222.cfargotunnel.com')
  assert.equal(
    calls.some((call) => call.path.includes('/cfd_tunnel/ha-tun-111')),
    false,
    'must never modify the homeassistant tunnel itself'
  )
})

test('refuses cleanup if target tunnel is locally configured (such as homeassistant)', async () => {
  const { calls, request } = mockCloudflare({
    tunnels: [{ id: 'ha-tun-111', name: 'homeassistant', remote_config: false }]
  })
  await assert.rejects(
    removeTunnelHostnameRoute({
      request,
      accountId: 'acct1',
      zoneId: 'zone1',
      tunnelId: 'ha-tun-111',
      tunnelName: 'homeassistant',
      hostname: 'ha.example.com'
    }),
    /locally configured tunnel/
  )
  assert.equal(calls.some((call) => call.method !== 'GET'), false)
})

test('worker requires confirmation before route cleanup, rejects ha.example.com setup, and never logs tokens', async () => {
  const realFetch = globalThis.fetch
  const secretToken = 'cf-super-secret-api-token-999'
  const mock = mockCloudflare({
    tunnels: [
      { id: 'ha-tun-111', name: 'homeassistant', remote_config: false },
      { id: 'orca-tun-222', name: 'orca-desktop', remote_config: true }
    ],
    configs: {
      'orca-tun-222': {
        config: {
          ingress: [
            { hostname: 'ha.example.com', service: 'http://127.0.0.1:6768', originRequest: {} },
            { service: 'http_status:404' }
          ]
        }
      }
    },
    dnsByHost: {
      'ha.example.com': [
        { id: 'dns-ha', type: 'CNAME', name: 'ha.example.com', content: 'orca-tun-222.cfargotunnel.com', proxied: true }
      ]
    }
  })

  globalThis.fetch = async (url, init = {}) => {
    const path = String(url).replace('https://api.cloudflare.com/client/v4', '')
    const method = init.method || 'GET'
    if (!String(url).startsWith('https://api.cloudflare.com/client/v4')) {
      return new Response('{}', { status: 404 })
    }
    const result = await mock.request(method, path, init.body ? JSON.parse(init.body) : undefined)
    return new Response(JSON.stringify({ success: true, result }), { status: 200 })
  }

  const handlers = new Map()
  const store = new Map([
    [
      'named-tunnel',
      {
        accountId: 'acct1',
        zoneId: 'zone1',
        zoneName: 'example.com',
        tunnelId: 'orca-tun-222',
        tunnelName: 'orca-desktop',
        hostname: 'ha.example.com',
        port: 6768
      }
    ],
    ['setup-complete', true]
  ])
  const secrets = new Map([['cloudflareApiToken', secretToken], ['cloudflareTunnelToken', 'fake-tunnel-token']])
  const settingsMap = new Map([
    ['mode', 'named'],
    ['hostname', 'ha.example.com'],
    ['tunnelName', 'orca-desktop'],
    ['localPort', 6768],
    ['autoStart', false]
  ])
  const logs = []
  const orca = {
    log: (m) => logs.push(m),
    host: { call: async () => ({ ok: true }) },
    panels: { handle: (name, fn) => handlers.set(name, fn), post: () => {} },
    commands: { register: () => {} },
    storage: {
      get: async (k) => store.get(k) ?? null,
      set: async (k, v) => {
        assertStrictJson(v)
        store.set(k, v)
      },
      delete: async (k) => void store.delete(k)
    },
    secrets: {
      get: async (k) => secrets.get(k) ?? null,
      set: async (k, v) => void secrets.set(k, v),
      delete: async (k) => void secrets.delete(k)
    },
    settings: {
      get: async (k) => (k ? settingsMap.get(k) : Object.fromEntries(settingsMap)),
      set: async (k, v) => void settingsMap.set(k, v)
    }
  }

  activate(orca)
  try {
    // 1. Setup with ha.example.com is rejected with structured suggestion
    const badSetup = await handlers.get('setup')({ mode: 'named', hostname: 'ha.example.com' })
    assert.equal(badSetup.ok, false)
    assert.equal(badSetup.needs, 'hostname')
    assert.equal(badSetup.suggestedHostname, 'orca.example.com')

    // 2. Cleanup without confirmation is refused
    const unconfirmed = await handlers.get('cleanup-named-route')({ hostname: 'ha.example.com' })
    assert.equal(unconfirmed.ok, false)
    assert.match(unconfirmed.error, /confirmation/i)
    assert.equal(mock.calls.some((c) => c.method !== 'GET'), false)

    // 3. Read-only inspection succeeds
    const inspected = await handlers.get('inspect-named-routes')({})
    assert.equal(inspected.ok, true)
    assert.equal(inspected.inspection.routes[0].hostname, 'ha.example.com')

    // 4. Confirmed cleanup removes ha.example.com from orca-desktop and restores DNS to homeassistant
    const cleaned = await handlers.get('cleanup-named-route')({
      hostname: 'ha.example.com',
      confirmed: true,
      dnsAction: 'restore',
      restoreDnsToTunnelId: 'ha-tun-111'
    })
    assert.equal(cleaned.ok, true, cleaned.error)
    assert.equal(cleaned.cleanup.removedHostname, 'ha.example.com')
    assert.equal(cleaned.cleanup.dnsStatus, 'restored-to:homeassistant')
    assert.equal(settingsMap.get('hostname'), 'orca.example.com')
    assert.equal(store.get('named-tunnel'), undefined)
    assert.equal(logs.join('\n').includes(secretToken), false, 'API token must never appear in logs')
  } finally {
    deactivate()
    globalThis.fetch = realFetch
  }
})
