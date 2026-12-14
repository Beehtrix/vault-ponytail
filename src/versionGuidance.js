import { cmpVersion } from './matcher.js'
import docVersions from './data/vault-doc-versions.json'

// Minor versions verified to serve versioned archives at
// https://developer.hashicorp.com/vault/{docs,api-docs}/v{minor}.x/...
// Vault 2.x uses the unversioned latest path on developer.hashicorp.com.
export const VERSIONED_DOC_MINORS = new Set(docVersions.versions)

const VERSION_BIT_BY_MINOR = new Map(
  docVersions.versions.map((ver, idx) => [ver, 1 << idx]),
)

const HASHICORP_VAULT_DOC_RE =
  /^(https:\/\/developer\.hashicorp\.com\/vault\/(docs|api-docs))\/(?!v\d+\.\d+\.x\/)([^#?]+)(.*)$/

function hasArchivedDoc(section, rawPath, vaultVersion) {
  const bit = VERSION_BIT_BY_MINOR.get(vaultVersion)
  if (!bit) return false
  const cleanPath = rawPath.replace(/\/+$/, '')
  const mask = docVersions.paths[`${section}/${cleanPath}`] || 0
  return (mask & bit) !== 0
}

/**
 * Rewrite an official developer.hashicorp.com Vault docs/api-docs URL to target
 * the selected Vault minor version archive when that exact path is verified in
 * the target archive. Moved/new pages, non-HashiCorp URLs (IBM Support KB,
 * GitHub source), and 2.x versions are returned unchanged.
 */
export function versionizeDocUrl(url, vaultVersion) {
  if (!url || typeof url !== 'string') return url
  if (!vaultVersion || !VERSIONED_DOC_MINORS.has(vaultVersion)) return url
  const m = HASHICORP_VAULT_DOC_RE.exec(url)
  if (!m) return url
  const [, prefix, section, path, suffix] = m
  if (!hasArchivedDoc(section, path, vaultVersion)) return url
  return `${prefix}/v${vaultVersion}.x/${path}${suffix}`
}

export function isVersionedDocUrl(url, vaultVersion) {
  if (!url || typeof url !== 'string') return false
  if (!vaultVersion || !VERSIONED_DOC_MINORS.has(vaultVersion)) return false
  const m = HASHICORP_VAULT_DOC_RE.exec(url)
  if (!m) return false
  return hasArchivedDoc(m[2], m[3], vaultVersion)
}

/**
 * Curated Vault version-specific behavior changes and troubleshooting caveats.
 * Each rule matches by subsystem (and optional keyword regex against entry text)
 * plus optional `since` / `until` minor version bounds.
 */
const VERSION_CAVEATS = [
  {
    id: 'audit-file-path-120',
    subsystems: ['audit'],
    since: '1.20',
    tag: 'Vault ≥1.20',
    note: 'Vault 1.20+ enforces stricter audit file_path validation (disallowing unsafe path traversal/symlinks). Starting in 1.20.1+ (not 1.20.0), file audit prefix options also require allow_audit_log_prefixing = true in server config.',
  },
  {
    id: 'audit-file-path-pre120',
    subsystems: ['audit'],
    until: '1.19',
    tag: 'Vault ≤1.19',
    note: 'Audit file devices require a writable file_path (or "stdout"/"discard") owned by the vault user; patched releases (1.16.23+, 1.18.12+, 1.19.7+) also require allow_audit_log_prefixing = true when using file audit prefix options.',
  },
  {
    id: 'raft-mlock',
    subsystems: ['seal', 'raft'],
    keywords: /\bmlock|oom|mmap|bolt\b/i,
    since: '1.15',
    tag: 'Raft + mlock',
    note: 'With Integrated Storage (Raft), HashiCorp recommends disable_mlock = true because BoltDB uses mmap and mlock can trigger OOM kills; disable OS swap instead.',
  },
  {
    id: 'raft-autopilot-116',
    subsystems: ['raft'],
    since: '1.16',
    tag: 'Vault ≥1.16',
    note: 'Check `vault operator raft autopilot state` for dead-server cleanup and non-voter/read-replica health; adjust max_entry_size only if large secrets or policies exceed the default Raft entry limit.',
  },
  {
    id: 'raft-recovery-115',
    subsystems: ['raft'],
    until: '1.15',
    tag: 'Vault 1.15',
    note: 'In Vault 1.15.x, verify Raft quorum via `vault operator raft list-peers` before using peers.json recovery; back up the raft.db directory before modifying cluster membership.',
  },
  {
    id: 'auth-lockout-116',
    subsystems: ['auth'],
    keywords: /\blockout|locked|userpass|ldap|approle|login|credential|password\b/i,
    since: '1.16',
    tag: 'Vault ≥1.16',
    note: 'User lockout is enabled by default for userpass, ldap, and approle; per-mount lockout config (`sys/mounts/<path>/tune`) overrides the global `sys/config/state/lockout` defaults.',
  },
  {
    id: 'auth-lockout-115',
    subsystems: ['auth'],
    keywords: /\blockout|locked|userpass|ldap|approle|login|credential|password\b/i,
    until: '1.15',
    tag: 'Vault 1.15',
    note: 'User lockout is enabled by default for userpass, ldap, and approle; check `vault read sys/config/state/lockout` to inspect lockout_threshold and lockout_duration.',
  },
  {
    id: 'tls-min-version',
    subsystems: ['tls'],
    since: '1.15',
    tag: 'Vault ≥1.15',
    note: 'TLS 1.0/1.1 are removed (minimum is tls12) and Go 1.21+ rejects SHA-1 certificates and CN-only certs without Subject Alternative Names (SANs).',
  },
  {
    id: 'pki-multi-issuer',
    subsystems: ['pki'],
    since: '1.15',
    tag: 'Vault ≥1.15',
    note: 'PKI uses multi-issuer mounts and automated tidy/CRL rebuilds; inspect `vault read <pki>/config/auto-tidy` and `vault list <pki>/issuers` when diagnosing expired or missing chain errors.',
  },
  {
    id: 'token-quotas',
    subsystems: ['token'],
    keywords: /\bquota|rate|lease|expir|batch|revoke\b/i,
    since: '1.15',
    tag: 'Vault ≥1.15',
    note: 'Batch tokens are non-renewable and skip lease storage; for 429 or lease-count spikes, inspect `vault list sys/quotas/rate-limit` and `vault list sys/quotas/lease-count`.',
  },
  {
    id: 'enterprise-license-116',
    subsystems: ['enterprise'],
    since: '1.16',
    tag: 'Enterprise ≥1.16',
    note: 'Vault Enterprise autoloads licenses via VAULT_LICENSE / license_path and automatically seals after license expiration; verify `vault read sys/license/status` and automated license reporting.',
  },
  {
    id: 'replication-wal',
    subsystems: ['replication'],
    since: '1.15',
    tag: 'Replication',
    note: 'Check `vault read -format=json sys/replication/status` on both primary and secondary; severe WAL lag or Merkle tree divergence may require secondary reindexing or re-bootstrapping.',
  },
  {
    id: 'plugin-versioning',
    subsystems: ['plugin'],
    since: '1.15',
    tag: 'Vault ≥1.15',
    note: 'Vault requires plugin_directory to be non-world-writable without symlinks, and plugin registration supports semantic version pinning (`version=v1.x.y`) plus `api_addr` for plugin mTLS.',
  },
  {
    id: 'ha-forwarding',
    subsystems: ['ha'],
    since: '1.15',
    tag: 'HA / Clustering',
    note: 'Standby request forwarding uses mutual TLS over cluster_addr (default port 8201); verify `X-Vault-Forward` is not disabled in listener config and cluster_addr resolves across all nodes.',
  },
  {
    id: 'storage-consul-deprecation',
    subsystems: ['storage'],
    keywords: /\bconsul\b/i,
    since: '1.16',
    tag: 'Vault ≥1.16',
    note: 'Integrated Storage (Raft) is the recommended HA storage backend; if running Consul storage, monitor Consul session lock latency and plan migration via `vault operator migrate`.',
  },
  {
    id: 'transit-key-versions',
    subsystems: ['transit'],
    since: '1.16',
    tag: 'Transit',
    note: 'Check key `min_decryption_version`, `min_encryption_version`, and `latest_version` via `vault read transit/keys/<name>` before trimming old key versions or rotating managed keys.',
  },
  {
    id: 'legacy-minor-eol',
    subsystems: null,
    until: '1.17',
    tag: 'Older release',
    note: 'Official HashiCorp doc links below are pinned to this older Vault minor archive; check the Vault upgrade notes if this behavior changed in newer releases.',
  },
]

function matchesRange(rule, vaultVersion) {
  if (rule.since && cmpVersion(vaultVersion, rule.since) < 0) return false
  if (rule.until && cmpVersion(vaultVersion, rule.until) > 0) return false
  return true
}

/**
 * Return up to `limit` relevant version-specific behavior caveats for a matched
 * entry and selected Vault minor version.
 */
export function getVersionCaveats(entry, vaultVersion, { limit = 2 } = {}) {
  if (!entry || !vaultVersion) return []
  const hay = `${entry.id || ''} ${entry.title || ''} ${entry.summary || ''}`
  const specific = []
  const generic = []

  for (const rule of VERSION_CAVEATS) {
    if (!matchesRange(rule, vaultVersion)) continue
    if (rule.subsystems && !rule.subsystems.includes(entry.subsystem)) continue
    if (rule.keywords && !rule.keywords.test(hay)) continue
    if (rule.subsystems) specific.push({ id: rule.id, tag: rule.tag, note: rule.note })
    else generic.push({ id: rule.id, tag: rule.tag, note: rule.note })
  }

  return [...specific, ...generic].slice(0, limit)
}
