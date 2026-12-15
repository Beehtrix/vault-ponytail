import { describe, expect, it } from 'vitest'
import { getVersionCaveats, isVersionedDocUrl, versionizeDocUrl } from '../src/versionGuidance.js'
import { analyze } from '../src/matcher.js'
import { buildTicketMarkdown } from '../src/exportMarkdown.js'

describe('versionizeDocUrl', () => {
  it('rewrites official HashiCorp Vault docs and api-docs URLs for supported 1.15–1.21 minors', () => {
    expect(
      versionizeDocUrl('https://developer.hashicorp.com/vault/docs/configuration/storage/raft', '1.18'),
    ).toBe('https://developer.hashicorp.com/vault/docs/v1.18.x/configuration/storage/raft')

    expect(
      versionizeDocUrl('https://developer.hashicorp.com/vault/api-docs/system/seal', '1.15'),
    ).toBe('https://developer.hashicorp.com/vault/api-docs/v1.15.x/system/seal')

    expect(isVersionedDocUrl('https://developer.hashicorp.com/vault/docs/configuration/storage/raft', '1.18')).toBe(true)
  })

  it('does not double-version already versioned URLs, 2.x releases, or non-HashiCorp links', () => {
    const already = 'https://developer.hashicorp.com/vault/docs/v1.18.x/configuration/storage/raft'
    expect(versionizeDocUrl(already, '1.19')).toBe(already)

    const unversioned = 'https://developer.hashicorp.com/vault/docs/configuration/storage/raft'
    expect(versionizeDocUrl(unversioned, '2.0')).toBe(unversioned)
    expect(versionizeDocUrl(unversioned, '2.2')).toBe(unversioned)
    expect(versionizeDocUrl(unversioned, null)).toBe(unversioned)
    expect(isVersionedDocUrl(unversioned, '2.2')).toBe(false)

    const kb = 'https://www.ibm.com/support/pages/node/7254020'
    expect(versionizeDocUrl(kb, '1.18')).toBe(kb)
    expect(isVersionedDocUrl(kb, '1.18')).toBe(false)

    const gh = 'https://github.com/hashicorp/vault/blob/main/audit/backend_file.go'
    expect(versionizeDocUrl(gh, '1.18')).toBe(gh)
  })

  it('keeps pages unchanged when missing or moved in the target archive', () => {
    const upgradeAnalyzer = 'https://developer.hashicorp.com/vault/docs/ui/upgrade-path-analyzer'
    expect(versionizeDocUrl(upgradeAnalyzer, '1.21')).toBe(upgradeAnalyzer)
    expect(isVersionedDocUrl(upgradeAnalyzer, '1.21')).toBe(false)

    const oldAutoload = 'https://developer.hashicorp.com/vault/docs/enterprise/license/autoloading'
    expect(versionizeDocUrl(oldAutoload, '1.21')).toBe(oldAutoload)
    expect(isVersionedDocUrl(oldAutoload, '1.21')).toBe(false)
    expect(versionizeDocUrl(oldAutoload, '1.18')).toBe(
      'https://developer.hashicorp.com/vault/docs/v1.18.x/enterprise/license/autoloading',
    )
  })
})

describe('getVersionCaveats', () => {
  it('returns version-specific audit caveats for 1.20+ vs <=1.19', () => {
    const entry = { id: 'audit-path-invalid', subsystem: 'audit', title: 'Audit file path not allowed', summary: '' }
    const v120 = getVersionCaveats(entry, '1.20')
    expect(v120.some((c) => c.id === 'audit-file-path-120')).toBe(true)
    expect(v120.some((c) => c.id === 'audit-file-path-pre120')).toBe(false)

    const v116 = getVersionCaveats(entry, '1.16')
    expect(v116.some((c) => c.id === 'audit-file-path-pre120')).toBe(true)
    expect(v116.some((c) => c.id === 'legacy-minor-eol')).toBe(true)
  })

  it('returns mlock + Raft caveat when mlock is matched', () => {
    const entry = { id: 'seal-mlock', subsystem: 'seal', title: 'Failed to lock memory (mlock)', summary: '' }
    const caveats = getVersionCaveats(entry, '1.18')
    expect(caveats.some((c) => c.id === 'raft-mlock')).toBe(true)
  })

  it('returns empty array when no version is selected', () => {
    expect(getVersionCaveats({ id: 'raft-lost-quorum', subsystem: 'raft', title: 'Lost quorum' }, null)).toEqual([])
  })
})

describe('Ticket Markdown export with version-aware docs & caveats', () => {
  it('includes version caveats and versioned HashiCorp doc URLs when a 1.x version is selected', () => {
    const log = '2024-05-01T10:00:00Z [WARN] storage.raft: heartbeat timeout reached, starting election'
    const results = analyze(log, { vaultVersion: '1.18', limit: 2 })
    const { markdown } = buildTicketMarkdown({ rawInput: log, results, vaultVersion: '1.18' })
    expect(markdown).toContain('**Version caveats (Vault 1.18.x):**')

    const noMatchMd = buildTicketMarkdown({
      rawInput: 'custom unrecognized error configuring pki acme issuer tidy safety_buffer',
      results: [],
      vaultVersion: '1.18',
    }).markdown
    expect(noMatchMd).toContain('https://developer.hashicorp.com/vault/docs/v1.18.x/')
  })
})
