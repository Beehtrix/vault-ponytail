import { describe, expect, it } from 'vitest'
import { analyze, normalize, normalizeLine, catalog, appliesTo, cmpVersion } from '../src/matcher.js'

const SUBSYSTEMS = [
  'raft', 'storage', 'seal', 'auth', 'pki', 'transit', 'replication', 'audit',
  'token', 'identity', 'tls', 'ha', 'network', 'enterprise',
]

const top = (text, n = 1) => analyze(text, { limit: n }).map((r) => r.entry.id)

describe('normalize', () => {
  it('strips ANSI codes, timestamps and hclog levels', () => {
    const line = '\x1b[31m2024-05-01T12:00:00.123Z [ERROR] core: failed to unseal\x1b[0m'
    expect(normalizeLine(line)).toBe('core: failed to unseal')
  })

  it('strips syslog/journald prefixes', () => {
    expect(normalizeLine('Nov 26 16:52:01 vault-0 vault[1234]: 2024-11-26T16:52:01.000Z [WARN]  storage.raft: heartbeat timeout reached'))
      .toBe('storage.raft: heartbeat timeout reached')
  })

  it('strips logfmt timestamp and level keys', () => {
    expect(normalizeLine('level=error time=2024-01-02T03:04:05Z msg="x"')).toBe('msg="x"')
  })

  it('strips logfmt keys when time= comes before level=', () => {
    expect(normalizeLine('time=2024-01-02T03:04:05Z level=error expiration: failed to revoke lease'))
      .toBe('expiration: failed to revoke lease')
  })

  it('keeps a leading "Error" word that is not a log level', () => {
    expect(normalizeLine('Error initializing listener of type tcp: listen tcp4 0.0.0.0:443: bind: permission denied'))
      .toBe('Error initializing listener of type tcp: listen tcp4 0.0.0.0:443: bind: permission denied')
  })

  it('strips lowercase colon-terminated levels', () => {
    expect(normalizeLine('error: expiration: failed to revoke lease')).toBe('expiration: failed to revoke lease')
  })

  it('drops blank lines', () => {
    expect(normalize('\n  \nfoo\n\n')).toEqual(['foo'])
  })
})

describe('catalog', () => {
  it('never recommends prefix force-revokes, role-replacing writes, or unconditional raft wipes', () => {
    const cmds = catalog.entries.flatMap((e) => e.troubleshooting_steps.map((st) => st.command || ''))
    expect(cmds.filter((c) => /lease revoke -force -prefix <(mount|path)/.test(c))).toEqual([])
    expect(cmds.filter((c) => /lease revoke -force(?! -prefix)/.test(c))).toEqual([])
    expect(cmds.filter((c) => /vault write \S+\/roles\//.test(c))).toEqual([])
    expect(cmds.filter((c) => /diff <\(openssl/.test(c))).toEqual([])
  })

  it('has at least 100 entries with unique ids', () => {
    const ids = catalog.entries.map((e) => e.id)
    expect(ids.length).toBeGreaterThanOrEqual(100)
    expect(new Set(ids).size).toBe(ids.length)
  })

  it.each(catalog.entries.map((e) => [e.id, e]))('%s is well formed', (_id, e) => {
    expect(SUBSYSTEMS).toContain(e.subsystem)
    expect(['internal', 'external', 'both']).toContain(e.location)
    expect(e.patterns.length).toBeGreaterThan(0)
    e.patterns.forEach((p) => expect(() => new RegExp(p, 'i')).not.toThrow())
    expect(e.summary).toBeTruthy()
    expect(Array.isArray(e.internal_causes)).toBe(true)
    expect(Array.isArray(e.external_causes)).toBe(true)
    expect(e.troubleshooting_steps.length).toBeGreaterThan(0)
    expect(e.references.length).toBeGreaterThan(0)
    expect(e.examples.length).toBeGreaterThan(0)
  })

  it.each(catalog.entries.map((e) => [e.id, e]))('%s examples rank it first', (id, e) => {
    for (const ex of e.examples) expect(top(ex)).toEqual([id])
  })
})

describe('version filtering', () => {
  it('compares minor versions numerically', () => {
    expect(cmpVersion('1.15', '2.0')).toBeLessThan(0)
    expect(cmpVersion('1.19', '1.9')).toBeGreaterThan(0)
    expect(cmpVersion('2.2', '2.2')).toBe(0)
  })

  it('applies entries without a versions field to every version', () => {
    expect(appliesTo({ id: 'x' }, '1.15')).toBe(true)
    expect(appliesTo({ id: 'x' }, '2.2')).toBe(true)
  })

  it('honours since/until ranges', () => {
    const e = { versions: { since: '1.19' } }
    expect(appliesTo(e, '1.15')).toBe(false)
    expect(appliesTo(e, '1.18')).toBe(false)
    expect(appliesTo(e, '1.19')).toBe(true)
    expect(appliesTo(e, '2.2')).toBe(true)
    const u = { versions: { until: '1.18' } }
    expect(appliesTo(u, '1.18')).toBe(true)
    expect(appliesTo(u, '1.19')).toBe(false)
  })

  it('excludes version-mismatched entries from analysis', () => {
    const removed = catalog.entries.find((e) => e.id === 'raft-node-removed')
    expect(removed.versions.since).toBe('1.19')
    const text = removed.examples[0]
    expect(analyze(text, { vaultVersion: '1.15' }).map((r) => r.entry.id)).not.toContain('raft-node-removed')
    expect(top(text, 3)).toContain('raft-node-removed')  // default: no version filtering
  })

  it('catalog exposes the supported version list starting at 1.15', () => {
    expect(catalog.vault_versions[0]).toBe('1.15')
    expect(catalog.vault_versions.length).toBeGreaterThanOrEqual(8)
  })

  it('version-tagged entries have well-formed ranges within the supported list', () => {
    const valid = new Set(catalog.vault_versions)
    for (const e of catalog.entries) {
      if (!e.versions) continue
      if (e.versions.since) expect(valid.has(e.versions.since)).toBe(true)
      if (e.versions.until) expect(valid.has(e.versions.until)).toBe(true)
      if (e.versions.since && e.versions.until) {
        expect(cmpVersion(e.versions.since, e.versions.until)).toBeLessThanOrEqual(0)
      }
    }
  })
})

describe('article ranking', () => {
  it('indexes a large set of Vault docs pages', async () => {
    const data = (await import('../src/data/vault-articles.json')).default
    expect(data.articles.length).toBeGreaterThan(500)
    for (const a of data.articles.slice(0, 50)) {
      expect(a.url).toMatch(/^https:\/\/developer\.hashicorp\.com\/vault\//)
      expect(a.title.length).toBeGreaterThan(2)
      expect(a.keywords.length).toBeGreaterThan(10)
    }
  })

  it('indexes verified IBM Support KB articles for HashiCorp Vault', async () => {
    const kb = (await import('../src/data/vault-kb-articles.json')).default
    expect(kb.articles.length).toBeGreaterThan(80)
    for (const a of kb.articles) {
      expect(a.url).toMatch(/^https:\/\/www\.ibm\.com\/support\/pages\//)
      expect(a.source).toBe('kb')
      expect(a.title.length).toBeGreaterThan(4)
      expect(a.keywords.length).toBeGreaterThan(10)
    }
  })

  it('ranks seal articles first for a seal error', async () => {
    const { rankArticles } = await import('../src/articles.js')
    const entry = catalog.entries.find((e) => e.id === 'seal-vault-sealed')
    const ranked = rankArticles(entry, entry.examples[0])
    expect(ranked.length).toBeGreaterThan(1)
    expect(ranked[0].article.url).toMatch(/^https:\/\/(developer\.hashicorp\.com\/vault\/|www\.ibm\.com\/support\/pages\/)/)
    const titles = ranked.map((r) => r.article.title.toLowerCase()).join(' ')
    expect(titles).toContain('seal')
    // ranked output is ordered by descending score
    const scores = ranked.map((r) => r.score)
    expect([...scores].sort((x, y) => y - x)).toEqual(scores)
  })

  it('surfaces real KB articles at the top for specific troubleshooting errors', async () => {
    const { rankArticles } = await import('../src/articles.js')
    for (const [id, expectedSubstring] of [
      ['seal-mlock', 'lock memory'],
      ['raft-lost-quorum', 'quorum'],
      ['raft-node-removed', 'removed'],
      ['tls-unknown-authority', 'unknown authority'],
      ['token-quota-exceeded', 'quota'],
      ['auth-kubernetes', 'kubernetes'],
      ['auth-approle', 'approle'],
    ]) {
      const entry = catalog.entries.find((e) => e.id === id)
      const ranked = rankArticles(entry, entry.examples[0])
      expect(ranked[0].article.source).toBe('kb')
      expect(ranked[0].article.url).toMatch(/^https:\/\/www\.ibm\.com\/support\/pages\//)
      expect(ranked[0].article.title.toLowerCase()).toContain(expectedSubstring)
    }
  })

  it('prefers conceptual guides over raw API references', async () => {
    const { rankArticles } = await import('../src/articles.js')
    const entry = catalog.entries.find((e) => e.id === 'raft-lost-quorum')
    const ranked = rankArticles(entry, entry.examples[0])
    expect(ranked[0].article.url).not.toContain('/api-docs/')
  })
})

describe('analyze: real-world log lines', () => {
  const cases = [
    ['2024-05-01T10:00:00.000Z [ERROR] core: failed to unseal: error="fetching stored unseal keys failed: failed to decrypt keys from storage: AccessDeniedException: The ciphertext refers to a customer master key that does not exist"', 'seal-awskms'],
    ['Error making API request.\n\nURL: GET https://vault:8200/v1/secret/data/app\nCode: 503. Errors:\n\n* Vault is sealed', 'seal-vault-sealed'],
    ['2024-05-01T10:00:00.000Z [WARN]  storage.raft: heartbeat timeout reached, starting election: last-leader-addr=10.0.0.2:8201 last-leader-id=vault-2', 'raft-heartbeat-election'],
    ['Code: 403. Errors:\n\n* 1 error occurred:\n\t* permission denied', 'token-permission-denied'],
    ['[ERROR] core: error during forwarded RPC request: error="rpc error: code = Unavailable desc = connection error"', 'ha-forwarding-failed'],
    ['Get "https://vault.example.com:8200/v1/sys/health": x509: certificate signed by unknown authority', 'tls-unknown-authority'],
    ['dial tcp 10.0.0.5:8200: connect: connection refused', 'network-connection-refused'],
    ['Error decrypting data: Error making API request.\n\nURL: PUT https://transit:8200/v1/transit/decrypt/autounseal\nCode: 403. Errors:\n\n* permission denied', 'seal-transit'],
  ]

  it.each(cases)('%s -> %s', (log, id) => {
    expect(top(log, 3)).toContain(id)
  })

  it('returns several ranked hits for a multi-error paste', () => {
    const paste = [
      '[ERROR] core: failed to unseal: error="fetching stored unseal keys failed"',
      '[WARN]  storage.raft: heartbeat timeout reached, starting election',
      'x509: certificate signed by unknown authority',
    ].join('\n')
    const results = analyze(paste, { limit: 10 })
    expect(results.length).toBeGreaterThanOrEqual(3)
    for (let i = 1; i < results.length; i++) {
      expect(results[i - 1].confidence).toBeGreaterThanOrEqual(results[i].confidence)
    }
  })

  it('confidence is an integer percentage', () => {
    const [r] = analyze('Vault is sealed')
    expect(Number.isInteger(r.confidence)).toBe(true)
    expect(r.confidence).toBeGreaterThan(0)
    expect(r.confidence).toBeLessThanOrEqual(100)
  })

  it('ranks lowercase "error:" lease revocation timeouts as revocation failures', () => {
    expect(top('error: expiration: failed to revoke lease: lease_id=database/creds/app/abc error="failed to revoke entry: dial tcp 10.0.2.5:5432: i/o timeout"')[0]).toBe('token-revocation-failed')
  })

  it('ranks timestamp-first logfmt lines by logger', () => {
    expect(top('time=2024-01-02T03:04:05Z level=error expiration: failed to revoke lease: lease_id=database/creds/app/abc')[0]).toBe('token-revocation-failed')
  })

  it('ranks multi-line Transit auto-unseal denials above generic token denials', () => {
    expect(top('Error decrypting data: Error making API request.\n\nURL: PUT https://transit:8200/v1/transit/decrypt/autounseal\nCode: 403. Errors:\n\n* permission denied')[0]).toBe('seal-transit')
  })

  it('does not treat an ordinary denied Transit API call as an auto-unseal failure', () => {
    const res = analyze('[INFO]  secrets.transit: key rotated: name=app\nError writing data to transit/encrypt/app: Error making API request.\n\nURL: PUT https://vault:8200/v1/transit/encrypt/app\nCode: 403. Errors:\n\n* permission denied')
    expect(res[0].entry.id).toBe('token-permission-denied')
    const transit = res.find((r) => r.entry.id === 'seal-transit')
    expect(transit?.matchedPatterns ?? []).toEqual([])
  })

  it('ranks an OS-level bind permission error as a listener problem, not a token denial', () => {
    const ids = top('Error initializing listener of type tcp: listen tcp 0.0.0.0:443: bind: permission denied', 5)
    expect(ids[0]).toBe('network-listener-bind')
    expect(ids).not.toContain('token-permission-denied')
  })

  it('does not treat file permission errors as token denials', () => {
    expect(top('error loading TLS cert: open /etc/vault.d/tls/vault.crt: permission denied', 5)).not.toContain('token-permission-denied')
  })

  it('ignores healthy raft startup lines', () => {
    expect(analyze('2024-05-01T10:00:00.000Z [INFO]  storage.raft: initial configuration: index=1 servers="[]"')).toEqual([])
    expect(analyze('[INFO]  storage.raft: entering follower state: follower="Node at 10.0.0.1:8201 [Follower]" leader-address= leader-id=')).toEqual([])
  })

  it('returns no matches for unrelated text', () => {
    expect(analyze('the quick brown fox jumps over the lazy dog')).toEqual([])
    expect(analyze('')).toEqual([])
  })

  it('matches user lockout errors', () => {
    expect(top('[ERROR] core: login attempts exceeded, user is locked out: request_path=auth/userpass/login/alice')).toEqual(['auth-user-locked-out'])
  })

  it('matches Vault Enterprise WAL overload on token creation', () => {
    const line = '[ERROR] core: failed to create token: error="failed to persist accessor index entry: overloaded, try again later"'
    expect(top(line)).toEqual(['wal-overloaded'])
  })

  it('matches Vault Enterprise licensing, namespace lock, Sentinel, and replication errors', () => {
    expect(top('[ERROR] core: licensing error: error="this license does not include HSM"')).toEqual(['enterprise-license-error'])
    expect(top('API access to this namespace has been locked by an administrator - "ns1/" must be unlocked to gain access.')).toEqual(['enterprise-namespace-locked'])
    expect(top('egp standard policy "cidr-check" evaluation resulted in denial.')).toEqual(['auth-sentinel-denied'])
    expect(top('[ERROR] replication.fsm: state is still irreconcilable after reindex, try reindexing primary cluster')).toEqual(['replication-irreconcilable'])
  })
})

describe('loggerSubsystem', async () => {
  const { loggerSubsystem } = await import('../src/matcher.js')
  it('maps hclog logger names to subsystems', () => {
    expect(loggerSubsystem('storage.raft: heartbeat timeout reached')).toBe('raft')
    expect(loggerSubsystem('expiration: failed to revoke lease')).toBe('token')
    expect(loggerSubsystem('core: failed to unseal')).toBeNull()
    expect(loggerSubsystem('no logger here')).toBeNull()
  })
})

describe('Tier 2 auto-indexed Vault log fallback', async () => {
  const { logIndex } = await import('../src/matcher.js')

  it('ships a valid sanitized auto-extracted index of 1000+ log templates', () => {
    expect(logIndex.entries.length).toBeGreaterThanOrEqual(1000)
    const allowedSubsystems = new Set([...SUBSYSTEMS, 'core'])
    for (const rec of logIndex.entries) {
      expect(typeof rec.m).toBe('string')
      expect(rec.m.length).toBeGreaterThanOrEqual(14)
      expect(allowedSubsystems.has(rec.s)).toBe(true)
      expect(['internal', 'external', 'both']).toContain(rec.l)
    }
  })

  it('falls back to Tier 2 for uncataloged Vault & Enterprise server log errors', () => {
    const shared = analyze('2024-05-01T10:00:00.000Z [ERROR] core: failed to audit request: path=secret/data/foo')
    expect(shared.length).toBeGreaterThan(0)
    expect(shared[0].entry.tier).toBe(2)
    expect(shared[0].entry.subsystem).toBe('audit')
    expect(shared[0].entry.enterprise).toBe(false)
    expect(shared[0].entry.troubleshooting_steps.length).toBeGreaterThan(0)

    const ent = analyze('2024-05-01T10:00:00.000Z [ERROR] audit: failed to parse audit exclusion config for device')
    expect(ent[0].entry.tier).toBe(2)
    expect(ent[0].entry.enterprise).toBe(true)
  })

  it('keeps Tier 1 curated playbooks ranked above Tier 2 when Tier 1 matches', () => {
    const res = analyze('[ERROR] core: login attempts exceeded, user is locked out: request_path=auth/userpass/login/alice')
    expect(res[0].entry.id).toBe('auth-user-locked-out')
    expect(res[0].entry.tier).toBeUndefined()

    const mixed = analyze([
      '[ERROR] core: failed to audit request: path=secret/data/foo',
      'Error making API request. Code: 403. Errors: * permission denied',
    ].join('\n'))
    expect(mixed[0].entry.tier).toBeUndefined()
  })

  it('emits only the most specific Tier 2 template per line (no substring duplicates)', () => {
    const res = analyze('[WARN] storage.raft: raft join: failed to unseal core')
    expect(res.length).toBe(1)
    expect(res[0].entry.subsystem).toBe('raft')
  })
})

describe('Tier 3 smart NoMatch fallback', async () => {
  const { inferLogContext } = await import('../src/matcher.js')
  const { rankArticlesForRawLog } = await import('../src/articles.js')

  it('infers subsystem and HTTP status from raw logs', () => {
    expect(inferLogContext('2024-05-01 [ERROR] storage.raft: custom plugin glitch Code: 503')).toEqual({
      subsystem: 'raft',
      httpStatus: 503,
    })
    expect(inferLogContext('request failed on path auth/oidc/callback status=403')).toEqual({
      subsystem: 'auth',
      httpStatus: 403,
    })
    expect(inferLogContext('{"@level":"error","plugin_module":"auth.custom","@module":"storage.raft","@message":"custom glitch","status_code":503}')).toEqual({
      subsystem: 'raft',
      httpStatus: 503,
    })
    expect(inferLogContext([
      '2024-05-01T10:00:00Z [INFO]  core: successfully mounted: path=auth/userpass/',
      '2024-05-01T10:00:01Z [ERROR] storage.raft: custom unrecognized glitch',
    ].join('\n'))).toEqual({
      subsystem: 'raft',
      httpStatus: null,
    })
    expect(inferLogContext([
      'WARN: auth/userpass/login slow response',
      'FATAL: storage.raft: unrecoverable custom failure',
    ].join('\n'))).toEqual({
      subsystem: 'raft',
      httpStatus: null,
    })
    expect(inferLogContext('completely unrelated sentence')).toEqual({
      subsystem: null,
      httpStatus: null,
    })
  })

  it('ranks relevant KB and official docs from raw uncataloged log text', () => {
    const hits = rankArticlesForRawLog('custom plugin error during raft autopilot snapshot rotation', { subsystem: 'raft' })
    expect(hits.length).toBeGreaterThan(0)
    expect(hits[0].article.url).toMatch(/^https:\/\//)
  })
})

describe('Tier 2 inner wrapped-error indexing', () => {
  it('surfaces both the outer log wrapper and inner root-cause error on wrapped server logs', () => {
    const line = '[ERROR] secrets.system.system_cadac0ac: enable audit mount failed: path=file/ error="file_path is required"'
    const res = analyze(line, { limit: 5 })
    const outer = res.find((r) => r.entry.tier === 2 && r.entry.kind === 'log' && /enable audit mount failed/i.test(r.entry.title))
    const inner = res.find((r) => r.entry.tier === 2 && r.entry.kind === 'err' && /file_path is required/i.test(r.entry.title))
    expect(outer).toBeDefined()
    expect(inner).toBeDefined()
    expect(inner.entry.subsystem).toBe('audit')
    expect(inner.entry.id).toMatch(/^auto-err-audit-/)
  })

  it('matches standalone CLI/API inner errors directly without an outer logger wrapper', () => {
    const cliErr = 'Error enabling: Error making API request.\n\nCode: 400. Errors:\n\n* file_path is required'
    const res = analyze(cliErr)
    expect(res.length).toBeGreaterThan(0)
    expect(res[0].entry.tier).toBe(2)
    expect(res[0].entry.kind).toBe('err')
    expect(res[0].entry.subsystem).toBe('audit')
    expect(res[0].entry.location).toBe('internal')
    expect(res[0].entry.title.toLowerCase()).toContain('file_path is required')

    const authErr = analyze('auth methods cannot create root tokens')
    expect(authErr.length).toBeGreaterThan(0)
    expect(authErr[0].entry.tier).toBe(2)
    expect(authErr[0].entry.kind).toBe('err')
    expect(authErr[0].entry.subsystem).toBe('auth')

    const raftErr = analyze('cannot provide both a leader_api_addr and auto_join')
    expect(raftErr.length).toBeGreaterThan(0)
    expect(raftErr[0].entry.tier).toBe(2)
    expect(raftErr[0].entry.kind).toBe('err')
    expect(raftErr[0].entry.subsystem).toBe('raft')
  })
})

describe('JSON-format server logs (log_format = "json")', () => {
  const jsonLine = (obj) => JSON.stringify(obj)

  it('rewrites a hclog JSON line into "module: message: key=value" form', () => {
    const line = jsonLine({
      '@level': 'error',
      '@message': 'failed to unseal',
      '@module': 'core',
      '@timestamp': '2024-05-01T10:00:00.000000Z',
      error: 'fetching stored unseal keys failed',
    })
    expect(normalizeLine(line)).toBe('core: failed to unseal: error="fetching stored unseal keys failed"')
  })

  it('handles JSON lines behind a journald prefix and lines without a module', () => {
    const line = `Nov 26 16:52:01 vault-0 vault[1234]: ${jsonLine({ '@level': 'warn', '@message': 'heartbeat timeout reached', '@timestamp': '2024-11-26T16:52:01Z' })}`
    expect(normalizeLine(line)).toBe('heartbeat timeout reached')
  })

  it('leaves JSON that is not a Vault server log line alone', () => {
    const audit = jsonLine({ type: 'response', request: { path: 'sys/health' } })
    expect(normalizeLine(audit)).toBe(audit)
    expect(normalizeLine('{not json')).toBe('{not json')
  })

  it('gives JSON lines the same top match as the equivalent text line', () => {
    const text = '2024-05-01T10:00:00.000Z [ERROR] core: failed to unseal: error="fetching stored unseal keys failed"'
    const json = jsonLine({
      '@level': 'error',
      '@message': 'failed to unseal',
      '@module': 'core',
      '@timestamp': '2024-05-01T10:00:00.000Z',
      error: 'fetching stored unseal keys failed',
    })
    const [fromText] = analyze(text)
    const [fromJson] = analyze(json)
    expect(fromJson.entry.id).toBe(fromText.entry.id)
    expect(fromJson.confidence).toBe(fromText.confidence)
  })

  it('ranks seal-wrapper-unreachable first regardless of JSON property order while keeping wrapped errors distinct', () => {
    const retryFirst = jsonLine({
      '@level': 'error',
      '@message': 'failed to unseal',
      '@module': 'core',
      retry: '2s',
      error: 'fetching stored unseal keys failed',
    })
    const retryLast = jsonLine({
      '@level': 'error',
      '@message': 'failed to unseal',
      '@module': 'core',
      error: 'fetching stored unseal keys failed',
      retry: '2s',
    })
    expect(analyze(retryFirst)[0].entry.id).toBe('seal-wrapper-unreachable')
    expect(analyze(retryLast)[0].entry.id).toBe('seal-wrapper-unreachable')

    const wrappedCause = jsonLine({
      '@level': 'error',
      '@message': 'failed to unseal',
      '@module': 'core',
      error: 'fetching stored unseal keys failed: AccessDeniedException: not authorized to perform kms:Decrypt',
      retry: '2s',
    })
    expect(analyze(wrappedCause)[0].entry.id).not.toBe('seal-wrapper-unreachable')
  })

  it('matches Tier 2 indexed log messages in JSON form', () => {
    const msg = "Error enabling audit device: audit type missing. Valid types include 'file', 'socket' and 'syslog'."
    const json = jsonLine({ '@level': 'error', '@message': msg, '@module': 'audit', '@timestamp': '2024-05-01T10:00:00Z' })
    const [top] = analyze(json)
    expect(top).toBeDefined()
    expect(top.entry.tier).toBe(2)
    expect(top.entry.subsystem).toBe('audit')
  })
})
