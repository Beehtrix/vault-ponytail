import { describe, expect, it } from 'vitest'
import { analyze } from '../src/matcher.js'
import {
  EXPLORER_COUNTS,
  buildExplorerHash,
  buildPlaybookHash,
  buildPlaybookUrl,
  findPlaybookById,
  parseExplorerHash,
  searchArticles,
  searchIndexedLogs,
  searchPlaybooks,
} from '../src/explorer.js'

describe('Playbook & KB Explorer', () => {
  it('exposes accurate catalog, auto-indexed log, and KB/docs counts', () => {
    expect(EXPLORER_COUNTS.playbooks).toBeGreaterThanOrEqual(118)
    expect(EXPLORER_COUNTS.indexedLogs).toBeGreaterThanOrEqual(1600)
    expect(EXPLORER_COUNTS.kbArticles).toBeGreaterThanOrEqual(114)
    expect(EXPLORER_COUNTS.docArticles).toBeGreaterThanOrEqual(800)
    expect(EXPLORER_COUNTS.articles).toBe(EXPLORER_COUNTS.kbArticles + EXPLORER_COUNTS.docArticles)
  })

  it('searches and filters curated playbooks by query, subsystem, location, enterprise, and version', () => {
    const all = searchPlaybooks()
    expect(all).toHaveLength(EXPLORER_COUNTS.playbooks)

    const byId = searchPlaybooks({ query: 'wal-overloaded' })
    expect(byId.length).toBeGreaterThan(0)
    expect(byId[0].id).toBe('wal-overloaded')

    const entRaft = searchPlaybooks({ subsystem: 'raft', location: 'both' })
    expect(entRaft.length).toBeGreaterThan(0)
    expect(entRaft.every((e) => e.subsystem === 'raft' && e.location === 'both')).toBe(true)

    const entOnly = searchPlaybooks({ enterpriseOnly: true })
    expect(entOnly.length).toBe(EXPLORER_COUNTS.enterprisePlaybooks)
    expect(entOnly.every((e) => e.enterprise)).toBe(true)

    const mlock = searchPlaybooks({ query: 'mlock' })
    expect(mlock.some((e) => e.id === 'seal-mlock')).toBe(true)

    // Multi-word queries must match all terms (cannot bypass with high partial score)
    expect(searchPlaybooks({ query: 'network connection refused ipv6' })).toHaveLength(0)

    // Trailing/inline punctuation in pasted error phrases should not hide matching playbooks
    expect(searchPlaybooks({ query: 'Unseal failed: invalid key' }).length).toBeGreaterThan(0)
    expect(searchPlaybooks({ query: 'Unseal failed, invalid key.' }).length).toBeGreaterThan(0)
    expect(searchArticles({ query: 'raft — quorum' }).length).toBeGreaterThan(0)

    // Versions, CLI flags, and comparison operators must remain intact (including version badge metadata)
    const v120 = searchPlaybooks({ query: '1.20' })
    expect(v120.some((e) => e.id === 'audit-path-invalid')).toBe(true)
    expect(v120.every((e) => JSON.stringify(e).includes('1.20'))).toBe(true)
    expect(searchPlaybooks({ query: 'vault -v' }).every((e) => JSON.stringify(e).toLowerCase().includes('-v'))).toBe(true)
    const neq = searchPlaybooks({ query: 'error != null' })
    expect(neq.length).toBeGreaterThan(0)
    expect(neq.every((e) => JSON.stringify(e).includes('!='))).toBe(true)
  })

  it('searches and filters auto-indexed Vault & Enterprise log templates', () => {
    const all = searchIndexedLogs()
    expect(all).toHaveLength(EXPLORER_COUNTS.indexedLogs)

    const auditErrs = searchIndexedLogs({ query: 'enable audit mount failed', subsystem: 'audit', level: 'error' })
    expect(auditErrs.length).toBeGreaterThan(0)
    expect(auditErrs.every((r) => r.subsystem === 'audit' && r.level === 'error')).toBe(true)

    const entLogs = searchIndexedLogs({ enterpriseOnly: true })
    expect(entLogs.length).toBe(EXPLORER_COUNTS.enterpriseLogs)
    expect(entLogs.every((r) => r.enterprise)).toBe(true)
  })

  it('searches and filters IBM Support KB articles and official Vault docs', () => {
    const kbOnly = searchArticles({ source: 'kb' })
    expect(kbOnly).toHaveLength(EXPLORER_COUNTS.kbArticles)
    expect(kbOnly.every((a) => a.source === 'kb')).toBe(true)

    const docsOnly = searchArticles({ source: 'docs' })
    expect(docsOnly).toHaveLength(EXPLORER_COUNTS.docArticles)

    const raftHits = searchArticles({ query: 'raft quorum' })
    expect(raftHits.length).toBeGreaterThan(0)
    expect(raftHits[0].title.toLowerCase()).toContain('raft')
  })

  it('resolves both Tier 1 playbooks and Tier 2 auto-indexed log entries by ID', () => {
    const tier1 = findPlaybookById('wal-overloaded')
    expect(tier1).not.toBeNull()
    expect(tier1.id).toBe('wal-overloaded')
    expect(tier1.enterprise).toBe(true)

    const sampleLog = searchIndexedLogs({ query: 'enable audit mount failed' })[0]
    const tier2 = findPlaybookById(sampleLog.id)
    expect(tier2).not.toBeNull()
    expect(tier2.id).toBe(sampleLog.id)
    expect(tier2.tier).toBe(2)
    expect(tier2.troubleshooting_steps.length).toBeGreaterThan(0)

    expect(findPlaybookById('')).toBeNull()
    expect(findPlaybookById('nonexistent-playbook-id')).toBeNull()
  })

  it('parses and builds shareable #playbook and #explore URL hashes cleanly', () => {
    expect(parseExplorerHash('')).toEqual({ view: 'analyze', playbookId: null, tab: 'playbooks', query: '', filters: {} })
    expect(parseExplorerHash('#unknown')).toEqual({ view: 'analyze', playbookId: null, tab: 'playbooks', query: '', filters: {} })

    const pbHash = buildPlaybookHash('wal-overloaded')
    expect(pbHash).toBe('#playbook=wal-overloaded')
    expect(parseExplorerHash(pbHash)).toEqual({
      view: 'playbook',
      playbookId: 'wal-overloaded',
      tab: 'playbooks',
      query: '',
      filters: {},
    })

    const expHash = buildExplorerHash({ tab: 'articles', query: 'raft quorum', filters: { articleSource: 'kb' } })
    expect(parseExplorerHash(expHash)).toEqual({
      view: 'explore',
      playbookId: null,
      tab: 'articles',
      query: 'raft quorum',
      filters: { articleSource: 'kb' },
    })

    const logHash = buildExplorerHash({
      tab: 'logs',
      query: 'audit',
      filters: { subsystem: 'core', level: 'warn', kind: 'err', enterpriseOnly: true },
    })
    expect(parseExplorerHash(logHash)).toEqual({
      view: 'explore',
      playbookId: null,
      tab: 'logs',
      query: 'audit',
      filters: { subsystem: 'core', level: 'warn', kind: 'err', enterpriseOnly: true },
    })

    expect(parseExplorerHash('#explore?tab=bogus&q=seal&source=kb&subsystem=nope')).toEqual({
      view: 'explore',
      playbookId: null,
      tab: 'playbooks',
      query: 'seal',
      filters: {},
    })

    expect(parseExplorerHash('#playbook=%E0%A4%A')).toEqual({
      view: 'playbook',
      playbookId: '%E0%A4%A',
      tab: 'playbooks',
      query: '',
      filters: {},
    })

    const fullUrl = buildPlaybookUrl('seal-awskms', {
      origin: 'https://owenzorrin.github.io',
      pathname: '/vault-ponytail/',
      search: '',
    })
    expect(fullUrl).toBe('https://owenzorrin.github.io/vault-ponytail/#playbook=seal-awskms')

    // Auto-indexed #playbook links default return tab to 'logs'
    expect(parseExplorerHash('#playbook=auto-audit-enable-audit-mount-failed-3')).toEqual({
      view: 'playbook',
      playbookId: 'auto-audit-enable-audit-mount-failed-3',
      tab: 'logs',
      query: '',
      filters: {},
    })
  })

  it('matches WARNING:-prefixed auto-indexed log examples when tried in Analyzer', () => {
    const entropyRec = searchIndexedLogs({ query: 'Entropy Augmentation' })[0]
    expect(entropyRec).toBeDefined()
    const entry = findPlaybookById(entropyRec.id)
    const hits = analyze(entry.examples[0], { limit: 5 })
    expect(hits.some((h) => h.entry.id === entry.id)).toBe(true)
  })

  it('filters and resolves inner wrapped-error templates in Explorer', () => {
    expect(EXPLORER_COUNTS.serverLogs).toBeGreaterThan(1000)
    expect(EXPLORER_COUNTS.innerErrors).toBeGreaterThan(1000)
    expect(EXPLORER_COUNTS.indexedLogs).toBe(EXPLORER_COUNTS.serverLogs + EXPLORER_COUNTS.innerErrors)

    const innerHits = searchIndexedLogs({ query: 'file_path is required', kind: 'err' })
    expect(innerHits.length).toBeGreaterThan(0)
    expect(innerHits.every((r) => r.kind === 'err')).toBe(true)

    const logOnlyHits = searchIndexedLogs({ query: 'file_path is required', kind: 'log' })
    expect(logOnlyHits.every((r) => r.kind === 'log')).toBe(true)

    const detail = findPlaybookById(innerHits[0].id)
    expect(detail).not.toBeNull()
    expect(detail.tier).toBe(2)
    expect(detail.kind).toBe('err')
    expect(parseExplorerHash(buildPlaybookHash(innerHits[0].id)).tab).toBe('logs')
  })
})
