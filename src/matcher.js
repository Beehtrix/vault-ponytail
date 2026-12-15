import defaultCatalog from './data/vault-errors.json'
import defaultLogIndex from './data/vault-log-index.json'
import defaultInnerErrors from './data/vault-inner-errors.json'
import { SUBSYSTEM_GUIDANCE } from './subsystemGuidance.js'

const ANSI_RE = /\x1b\[[0-9;?]*[ -\/]*[@-~]/g
const PREFIX_RES = [
  // syslog / journald: "Nov 26 16:52:01 host vault[1234]: "
  /^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+?(\[\d+\])?:\s*/,
  // ISO-8601 / RFC3339 timestamps, optionally bracketed
  /^\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?\s*/,
  // Go log package: "2024/01/02 15:04:05 "
  /^\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*/,
  // hclog level: "[ERROR] ", "[WARN]  ", "ERROR: "
  // Bracketed or colon-terminated levels in any case; bare levels only in upper
  // case so CLI messages such as "Error initializing listener" keep their first word.
  /^\[(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|PANIC|CRIT)\]:?\s*/i,
  /^(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|PANIC|CRIT):\s+/i,
  /^(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|PANIC|CRIT)\s+/,
  // logfmt / JSON-ish level and timestamp keys, in either order
  /^(?:@?level|lvl)=["']?\w+["']?\s+/i,
  /^(?:@?timestamp|time|ts)=["']?[0-9T:.\-+Z]+["']?\s+/i,
]
const KV_TIMESTAMP_RE = /\b(?:@?timestamp|time|ts)=["']?[0-9T:.\-+Z]+["']?\s*/gi

const STOPWORDS = new Set([
  'the', 'and', 'for', 'from', 'with', 'not', 'was', 'are', 'has', 'have', 'this',
  'that', 'error', 'err', 'failed', 'failure', 'vault', 'into', 'when', 'while',
])

export const GENERIC_TRIAGE = [
  { step: 'Check seal state, HA mode and storage type of the node', command: 'vault status' },
  { step: 'Check node health from the load balancer point of view', command: 'curl -s $VAULT_ADDR/v1/sys/health | jq' },
  { step: 'Reproduce with debug logging to capture the full error chain', command: 'vault monitor -log-level=debug' },
  { step: 'Or restart the server with debug logging enabled', command: 'vault server -config=/etc/vault.d -log-level=debug' },
  { step: 'Check the audit log for the failing request (path, client token accessor, error)', command: 'vault audit list -detailed' },
  { step: 'Check storage backend health (raft peers / Consul / cloud backend status)', command: 'vault operator raft list-peers' },
  { step: 'Run the built-in diagnostics against the server config', command: 'vault operator diagnose -config=/etc/vault.d/vault.hcl' },
]

export function stripAnsi(text) {
  return text.replace(ANSI_RE, '')
}

function formatHclogValue(value) {
  const str = typeof value === 'string' ? value : JSON.stringify(value)
  return /[\s"=]/.test(str) || str === '' ? JSON.stringify(str) : str
}

// Vault's `log_format = "json"` writes hclog JSON lines:
//   {"@level":"error","@message":"failed to unseal","@module":"core","@timestamp":"…","error":"…"}
// Rewrite them into the text form hclog would print ("core: failed to unseal: error=\"…\"") so the
// catalog, the indexed log templates and logger-affinity scoring treat both formats the same.
// Returns null when the line is not a Vault JSON log object.
export function jsonLogToText(line) {
  if (line[0] !== '{' || line[line.length - 1] !== '}') return null
  let obj
  try {
    obj = JSON.parse(line)
  } catch {
    return null
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null
  if (typeof obj['@message'] !== 'string') return null

  const module = typeof obj['@module'] === 'string' ? obj['@module'].trim() : ''
  const message = obj['@message'].trim()
  const entries = Object.entries(obj)
    .filter(([key, value]) => !key.startsWith('@') && value !== null && value !== undefined)
  const nonError = entries.filter(([key]) => key !== 'error' && key !== 'err')
  const errorFields = entries.filter(([key]) => key === 'error' || key === 'err')
  const fields = [...nonError, ...errorFields].map(([key, value]) => `${key}=${formatHclogValue(value)}`)

  let out = module ? `${module}: ${message}` : message
  if (fields.length > 0) out += `: ${fields.join(' ')}`
  return out
}

export function normalizeLine(line) {
  let out = stripAnsi(line).trim()
  let changed = true
  while (changed) {
    changed = false
    for (const re of PREFIX_RES) {
      const next = out.replace(re, '')
      if (next !== out) {
        out = next
        changed = true
      }
    }
  }
  const fromJson = jsonLogToText(out)
  if (fromJson !== null) return fromJson.replace(/\s+/g, ' ').trim()
  return out.replace(KV_TIMESTAMP_RE, '').replace(/\s+/g, ' ').trim()
}

export function normalize(text) {
  return String(text ?? '')
    .split(/\r?\n/)
    .map(normalizeLine)
    .filter(Boolean)
}

export function tokenize(text) {
  return (text.toLowerCase().match(/[a-z0-9_]+/g) || []).filter(
    (t) => t.length >= 3 && !STOPWORDS.has(t),
  )
}

// Turn a regex source into the literal words it would match, for fuzzy overlap.
function patternTokens(pattern) {
  const literal = pattern
    .replace(/\(\?<?[!=](?:[^()]|\([^()]*\))*\)/g, ' ')
    .replace(/\([^()]*\)\?/g, ' ')
    .replace(/\\[bBdDsSwW]/g, ' ')
    .replace(/\\(.)/g, '$1')
    .replace(/\[[^\]]*\]/g, ' ')
    .replace(/\{\d+(,\d*)?\}/g, ' ')
  return [...new Set(tokenize(literal))]
}

// hclog logger names (e.g. "storage.raft: ...") hint at the subsystem that emitted the line.
const LOGGER_SUBSYSTEMS = [
  [/^storage\.raft|^raft/, 'raft'],
  [/^storage/, 'storage'],
  [/^expiration|^token/, 'token'],
  [/^replication/, 'replication'],
  [/^audit/, 'audit'],
  [/^identity/, 'identity'],
  [/^secrets\.pki|^pki/, 'pki'],
  [/^secrets\.transit|^transit/, 'transit'],
  [/^auth\./, 'auth'],
  [/^core\.cluster-listener|^core\.request-forward|^ha/, 'ha'],
  [/^seal|^core\.seal/, 'seal'],
]

export function loggerSubsystem(line) {
  const m = /^([a-z][\w-]*(?:\.[\w-]+)*):\s/i.exec(line)
  if (!m) return null
  const hit = LOGGER_SUBSYSTEMS.find(([re]) => re.test(m[1].toLowerCase()))
  return hit ? hit[1] : null
}

// CLI/API errors span several lines ("Code: 403. Errors:" / "* permission denied"),
// so patterns are also tried against short windows of consecutive lines.
const WINDOW = 6

function windows(lines) {
  const out = []
  for (let i = 0; i < lines.length - 1; i++) {
    out.push(lines.slice(i, i + WINDOW).join(' '))
  }
  return out
}

const compiledCache = new WeakMap()

function compile(catalog) {
  if (compiledCache.has(catalog)) return compiledCache.get(catalog)
  const compiled = catalog.entries.map((entry) => ({
    entry,
    patterns: entry.patterns.map((source) => ({
      source,
      re: new RegExp(source, 'i'),
      tokens: patternTokens(source),
      specificity: Math.min(patternTokens(source).length, 6) / 6,
    })),
  }))
  compiledCache.set(catalog, compiled)
  return compiled
}

function scoreEntry(compiledEntry, lines, blocks, inputTokens) {
  const hitPatterns = new Set()
  const specificity = new Map(compiledEntry.patterns.map((p) => [p.source, p.specificity]))
  const matchedLines = new Set()
  let longestMatch = 0
  let loggerAffinity = false
  let deepestPosition = 0
  let bestOverlap = 0
  let bestOverlapTokens = 0

  for (const p of compiledEntry.patterns) {
    for (const line of lines) {
      const m = p.re.exec(line)
      if (m) {
        hitPatterns.add(p.source)
        matchedLines.add(line)
        longestMatch = Math.max(longestMatch, m[0].length)
        // Go error chains put the root cause last: prefer matches further right.
        deepestPosition = Math.max(deepestPosition, m.index / Math.max(line.length, 1))
        if (loggerSubsystem(line) === compiledEntry.entry.subsystem) loggerAffinity = true
      }
    }
    if (!hitPatterns.has(p.source)) {
      for (const block of blocks) {
        const m = p.re.exec(block)
        if (m) {
          hitPatterns.add(p.source)
          matchedLines.add(block)
          longestMatch = Math.max(longestMatch, m[0].length)
          break
        }
      }
    }
    if (p.tokens.length >= 2) {
      const shared = p.tokens.filter((t) => inputTokens.has(t)).length
      const overlap = shared / p.tokens.length
      if (overlap > bestOverlap || (overlap === bestOverlap && p.tokens.length > bestOverlapTokens)) {
        bestOverlap = overlap
        bestOverlapTokens = p.tokens.length
      }
    }
  }

  let score = 0
  if (hitPatterns.size > 0) {
    // Specific (many-literal-word) patterns outrank generic ones like "permission denied".
    const specs = [...hitPatterns].map((src) => specificity.get(src)).sort((a, b) => b - a)
    const extra = specs.slice(1, 3).reduce((sum, s) => sum + s, 0)
    score =
      0.5 +
      0.25 * specs[0] +
      0.05 * extra +
      0.1 * bestOverlap +
      0.02 * deepestPosition +
      (loggerAffinity ? 0.06 : 0) +
      Math.min(longestMatch / 2000, 0.03)
  } else if (bestOverlapTokens >= 4 && bestOverlap >= 0.75) {
    // No regex hit: only a long pattern that shares most of its words counts.
    score = 0.5 * bestOverlap
  }

  return {
    score: Math.min(score, 1),
    regexHits: hitPatterns.size,
    overlap: bestOverlap,
    matchedPatterns: [...hitPatterns],
    matchedLines: [...matchedLines],
  }
}

/**
 * Analyze pasted Vault log text against the error catalog.
 * Returns matches sorted by confidence (0-100), highest first.
 */
// Minor-granularity compare, e.g. cmpVersion("1.15", "2.0") < 0
export function cmpVersion(a, b) {
  const pa = a.split('.').map(Number)
  const pb = b.split('.').map(Number)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0)
    if (d) return d
  }
  return 0
}

// True when an entry's version range covers the given Vault minor version.
// Entries without a `versions` field apply to every supported version.
export function appliesTo(entry, vaultVersion) {
  if (!vaultVersion || !entry.versions) return true
  const { since, until } = entry.versions
  if (since && cmpVersion(vaultVersion, since) < 0) return false
  if (until && cmpVersion(vaultVersion, until) > 0) return false
  return true
}

const FORMAT_VERB_RE = /%[+\-#0 ]*\d*(?:\.\d+)?[vTtbcdoqxXUeEfFgGspw]/g

function compileTemplate(msg) {
  const parts = normalizeLine(msg).split(FORMAT_VERB_RE)
  const escaped = parts.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*?')
  const withoutLogger = parts.join('').replace(/^[a-z][\w-]*(?:\.[\w-]+)*:\s*/i, '')
  const staticLen = withoutLogger.replace(/[^a-z0-9]/gi, '').length
  const anchor = parts.reduce((best, p) => (p.length > best.length ? p : best), '').toLowerCase()
  return { re: new RegExp(escaped, 'i'), staticLen, anchor }
}

function buildCompiledTier2Item(rec, idx, kind, idPrefix) {
  const { re, staticLen, anchor } = compileTemplate(rec.m)
  const cleanTitle = rec.m.replace(FORMAT_VERB_RE, '<…>').replace(/[:\s]+$/, '')
  const slug = cleanTitle.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 36)
  const id = `${idPrefix}-${rec.s}-${slug}-${idx}`
  return { rec, idx, kind, id, re, staticLen, anchor, cleanTitle }
}

const compiledLogIndex = [
  ...defaultLogIndex.entries.map((rec, i) => buildCompiledTier2Item(rec, i, 'log', 'auto')),
  ...defaultInnerErrors.entries.map((rec, i) => buildCompiledTier2Item(rec, i, 'err', 'auto-err')),
]

const compiledLogIndexById = new Map(compiledLogIndex.map((item) => [item.id, item]))

function synthesizeTier2Entry(item) {
  const { rec, id, kind, cleanTitle } = item
  const guide = SUBSYSTEM_GUIDANCE[rec.s] || SUBSYSTEM_GUIDANCE.core
  const summary =
    kind === 'err'
      ? `Matched a known Vault inner error (${rec.s} subsystem) often wrapped inside server logs or returned by the Vault CLI/API. Review the ranked KB & docs and subsystem triage steps below.`
      : `Matched a known Vault${rec.e ? ' Enterprise' : ''} ${rec.lv.toUpperCase()} server log message in the ${rec.s} subsystem. Review the ranked KB & docs and subsystem triage steps below.`
  return {
    id,
    tier: 2,
    kind,
    title: cleanTitle.charAt(0).toUpperCase() + cleanTitle.slice(1),
    subsystem: rec.s,
    enterprise: Boolean(rec.e),
    location: rec.l,
    patterns: [rec.m],
    summary,
    internal_causes: guide.internal_causes,
    external_causes: guide.external_causes,
    troubleshooting_steps: guide.troubleshooting_steps,
    references: guide.references,
    examples: [rec.m],
  }
}

export function getIndexedLogRecords() {
  return compiledLogIndex.map((item) => ({
    id: item.id,
    idx: item.idx,
    kind: item.kind,
    message: item.rec.m,
    title: item.cleanTitle.charAt(0).toUpperCase() + item.cleanTitle.slice(1),
    subsystem: item.rec.s,
    location: item.rec.l,
    level: item.rec.lv,
    enterprise: Boolean(item.rec.e),
  }))
}

export function getTier2EntryById(id) {
  const item = compiledLogIndexById.get(id)
  return item ? synthesizeTier2Entry(item) : null
}

function isBetterTier2Hit(candidate, current) {
  if (!current) return true
  if (candidate.score !== current.score) return candidate.score > current.score
  if (candidate.item.staticLen !== current.item.staticLen) {
    return candidate.item.staticLen > current.item.staticLen
  }
  return !candidate.item.rec.e && Boolean(current.item.rec.e)
}

function spansOverlap(a, b) {
  return a.start < b.end && b.start < a.end
}

function matchTier2(lines, unmatchedLines) {
  if (unmatchedLines.length === 0) return []
  const byId = new Map()
  const recordHit = (hit, line) => {
    const existing = byId.get(hit.item.id)
    if (existing) {
      existing.matchedLines.push(line)
      if (hit.score > existing.score) existing.score = hit.score
    } else {
      byId.set(hit.item.id, {
        entry: synthesizeTier2Entry(hit.item),
        score: hit.score,
        regexHits: 1,
        overlap: 1,
        matchedPatterns: [hit.item.rec.m],
        matchedLines: [line],
      })
    }
  }

  for (const line of unmatchedLines) {
    const lineLower = line.toLowerCase()
    const lineSub = loggerSubsystem(line)
    let bestLog = null
    let bestErr = null

    for (const item of compiledLogIndex) {
      if (item.anchor && !lineLower.includes(item.anchor)) continue
      const m = item.re.exec(line)
      if (!m) continue
      const loggerAffinity = lineSub === item.rec.s
      const deepest = m.index / Math.max(line.length, 1)
      const score = Math.min(
        0.48 +
          Math.min(item.staticLen / 200, 0.25) +
          (loggerAffinity ? 0.05 : 0) +
          (item.kind === 'err' ? 0.03 * deepest : 0),
        0.78,
      )
      const candidate = { item, score, start: m.index, end: m.index + m[0].length }
      if (item.kind === 'err') {
        if (isBetterTier2Hit(candidate, bestErr)) bestErr = candidate
      } else if (isBetterTier2Hit(candidate, bestLog)) {
        bestLog = candidate
      }
    }

    if (bestLog && bestErr) {
      if (!spansOverlap(bestLog, bestErr)) {
        recordHit(bestLog, line)
        recordHit(bestErr, line)
      } else if (isBetterTier2Hit(bestErr, bestLog) && bestErr.score > bestLog.score) {
        recordHit(bestErr, line)
      } else {
        recordHit(bestLog, line)
      }
    } else if (bestLog) {
      recordHit(bestLog, line)
    } else if (bestErr) {
      recordHit(bestErr, line)
    }
  }
  return [...byId.values()]
}

const PATH_SUBSYSTEMS = [
  [/\b(?:sys\/storage\/raft|storage\.raft:)/i, 'raft'],
  [/\bsys\/replication\b|\breplication[\w.]*:/i, 'replication'],
  [/\bsys\/(?:namespaces|license|sync|control-group)\b/i, 'enterprise'],
  [/\bsys\/(?:seal|unseal|managed-keys|sealwrap)\b/i, 'seal'],
  [/\bsys\/audit\b|\baudit:/i, 'audit'],
  [/\bauth\//i, 'auth'],
  [/\bpki(?:_[\w-]+)?\//i, 'pki'],
  [/\btransit\//i, 'transit'],
  [/\bidentity\//i, 'identity'],
  [/\btoken\b|\bexpiration:/i, 'token'],
]

function subsystemFromModule(mod) {
  if (!mod) return null
  const hit = LOGGER_SUBSYSTEMS.find(([re]) => re.test(mod.toLowerCase()))
  return hit ? hit[1] : null
}

const LEADING_TS_PREFIX_RE =
  /^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+?(?:\[\d+\])?:\s*|\[?\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?\s+(?:(?!\[?(?:ERROR|ERR|FATAL|PANIC|CRIT|WARN|WARNING|INFO|DEBUG|TRACE)\b\]?)\S+\s+\S+?(?:\[\d+\])?:\s*)?)+/

const ERROR_LINE_RE = /(?:\[(?:ERROR|ERR|FATAL|PANIC|CRIT)\]|(?:^|\s)(?:ERROR|ERR|FATAL|PANIC|CRIT):|["']?@?(?:level|lvl)["']?\s*[:=]\s*["']?(?:error|err|fatal|panic|crit)\b)/i
const BARE_ERROR_PREFIX_RE = /^(?:ERROR|ERR|FATAL|PANIC|CRIT)\s+/
const WARN_LINE_RE = /(?:\[(?:WARN|WARNING)\]|(?:^|\s)(?:WARN|WARNING):|["']?@?(?:level|lvl)["']?\s*[:=]\s*["']?(?:warn|warning)\b)/i
const BARE_WARN_PREFIX_RE = /^(?:WARN|WARNING)\s+/
const INFO_DEBUG_LINE_RE = /(?:\[(?:INFO|DEBUG|TRACE)\]|(?:^|\s)(?:INFO|DEBUG|TRACE):|["']?@?(?:level|lvl)["']?\s*[:=]\s*["']?(?:info|debug|trace)\b)/i
const BARE_INFO_PREFIX_RE = /^(?:INFO|DEBUG|TRACE)\s+/

function stripLeadingTimestamp(raw) {
  return stripAnsi(String(raw ?? '')).trim().replace(LEADING_TS_PREFIX_RE, '')
}
function isErrorLine(raw) {
  const clean = stripAnsi(String(raw ?? '')).trim()
  return ERROR_LINE_RE.test(clean) || BARE_ERROR_PREFIX_RE.test(stripLeadingTimestamp(clean))
}
function isWarnLine(raw) {
  const clean = stripAnsi(String(raw ?? '')).trim()
  return WARN_LINE_RE.test(clean) || BARE_WARN_PREFIX_RE.test(stripLeadingTimestamp(clean))
}
function isInfoDebugLine(raw) {
  const clean = stripAnsi(String(raw ?? '')).trim()
  return INFO_DEBUG_LINE_RE.test(clean) || BARE_INFO_PREFIX_RE.test(stripLeadingTimestamp(clean))
}

export function inferLogContext(text) {
  const rawLines = String(text ?? '')
    .split(/\r?\n/)
    .map((raw) => ({ raw: stripAnsi(raw).trim(), norm: normalizeLine(raw) }))
    .filter((x) => x.norm)

  // Check ERROR/FATAL lines first, then WARN, then unleveled, then INFO/DEBUG
  // so warnings or startup INFO lines never override a fatal/error line.
  const priority = (raw) => {
    if (isErrorLine(raw)) return 0
    if (isWarnLine(raw)) return 1
    if (isInfoDebugLine(raw)) return 3
    return 2
  }
  const ordered = [...rawLines].sort((a, b) => priority(a.raw) - priority(b.raw))

  let subsystem = null
  let httpStatus = null
  for (const { norm: line } of ordered) {
    if (!subsystem) {
      subsystem = loggerSubsystem(line)
      if (!subsystem) {
        const modMatch = /(?:^|[\s{,])["']?@?module["']?\s*[:=]\s*["']([^"'\s]+)["']?/i.exec(line)
        if (modMatch) subsystem = subsystemFromModule(modMatch[1])
      }
      if (!subsystem) {
        const hit = PATH_SUBSYSTEMS.find(([re]) => re.test(line))
        if (hit) subsystem = hit[1]
      }
    }
    if (!httpStatus) {
      const m = /["']?(?:Code|status(?:_code| code)?)["']?\s*[:=]\s*["']?([45]\d{2})\b/i.exec(line)
      if (m) httpStatus = Number(m[1])
    }
    if (subsystem && httpStatus) break
  }
  return { subsystem, httpStatus }
}

export const VAULT_VERSIONS = defaultCatalog.vault_versions || []

export function analyze(text, { catalog = defaultCatalog, limit = 5, minScore = 0.3, vaultVersion = null, includeAutoIndex = true } = {}) {
  const rawLines = String(text ?? '').split(/\r?\n/)
  const lines = []
  const uniqueSet = new Set()
  const uniqueLines = []
  const highPriorityNorm = new Set()
  const nonInfoIndices = []

  for (const raw of rawLines) {
    const norm = normalizeLine(raw)
    if (!norm) continue
    const idx = lines.length
    lines.push(norm)
    if (!uniqueSet.has(norm)) {
      uniqueSet.add(norm)
      uniqueLines.push(norm)
    }
    if (isErrorLine(raw) || isWarnLine(raw)) {
      highPriorityNorm.add(norm)
      nonInfoIndices.push(idx)
    } else if (!isInfoDebugLine(raw)) {
      nonInfoIndices.push(idx)
    }
  }
  if (lines.length === 0) return []

  const inputTokens = new Set(tokenize(uniqueLines.slice(0, 4000).join(' ')))
  // Multi-line CLI/API errors span consecutive lines. On large logs, build consecutive
  // windows around non-INFO/DEBUG lines (deduped by window text) so repeated chatter
  // never crowds out multiline diagnoses later in the file.
  let blocks
  if (lines.length <= 1500) {
    blocks = windows(lines)
  } else {
    const blockSet = new Set()
    const addWindowAt = (start) => {
      if (start < 0 || start >= lines.length - 1 || blockSet.size >= 1500) return
      blockSet.add(lines.slice(start, start + WINDOW).join(' '))
    }
    for (const idx of nonInfoIndices) {
      addWindowAt(idx - 1)
      addWindowAt(idx)
      if (blockSet.size >= 1500) break
    }
    for (let i = 0; i < Math.min(lines.length - 1, 500) && blockSet.size < 1500; i++) {
      addWindowAt(i)
    }
    blocks = [...blockSet]
  }

  const allCompiled = compile(catalog)
  const tier1CoveredLines = new Set()
  const tier1Results = []

  for (const c of allCompiled) {
    const scored = scoreEntry(c, uniqueLines, blocks, inputTokens)
    if (scored.regexHits > 0) {
      for (const ml of scored.matchedLines) tier1CoveredLines.add(ml)
    }
    if (appliesTo(c.entry, vaultVersion) && scored.score >= minScore) {
      tier1Results.push({ entry: c.entry, ...scored })
    }
  }

  let combined = tier1Results
  if (includeAutoIndex && catalog === defaultCatalog) {
    let unmatchedLines = uniqueLines.filter((l) => !tier1CoveredLines.has(l))
    if (unmatchedLines.length > 1500) {
      // On very large logs, prioritize ERROR/WARN lines so they are never crowded out by INFO chatter.
      const prioritized = unmatchedLines.filter((l) => highPriorityNorm.has(l))
      const rest = unmatchedLines.filter((l) => !highPriorityNorm.has(l))
      unmatchedLines = [...prioritized, ...rest].slice(0, 1500)
    }
    const tier2Results = matchTier2(uniqueLines, unmatchedLines).filter((r) => r.score >= minScore)
    if (tier2Results.length > 0) combined = [...tier1Results, ...tier2Results]
  }

  const rankBucket = (r) => {
    if (!r.entry.tier && r.regexHits > 0) return 2
    if (r.entry.tier === 2) return 1
    return 0
  }

  return combined
    .sort((a, b) => rankBucket(b) - rankBucket(a) || b.score - a.score || b.regexHits - a.regexHits)
    .slice(0, limit)
    .map((r) => ({ ...r, confidence: Math.round(r.score * 100) }))
}

export const catalog = defaultCatalog
export const logIndex = defaultLogIndex
export const innerErrorIndex = defaultInnerErrors
