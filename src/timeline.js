import { normalizeLine, stripAnsi } from './matcher.js'

const FORMAT_VERB_RE = /%[+\-#0 ]*\d*(?:\.\d+)?[vTtbcdoqxXUeEfFgGspw]/g

const ISO_TS_RE =
  /(?:^|[\s[{"'=])(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/
const GO_TS_RE = /^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)/
const SYSLOG_TS_RE = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\b/

const MONTHS = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
}

const LEADING_TS_PREFIX_RE =
  /^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+?(?:\[\d+\])?:\s*|\[?\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?\s+(?:(?!\[?(?:ERROR|ERR|FATAL|PANIC|CRIT|WARN|WARNING|INFO|DEBUG|TRACE)\b\]?)\S+\s+\S+?(?:\[\d+\])?:\s*)?)+/

const ERROR_RE =
  /(?:\[(?:ERROR|ERR|FATAL|PANIC|CRIT)\]|(?:^|\s)(?:ERROR|ERR|FATAL|PANIC|CRIT):|["']?@?(?:level|lvl)["']?\s*[:=]\s*["']?(?:error|err|fatal|panic|crit)\b)/i
const BARE_ERROR_PREFIX_RE = /^(?:ERROR|ERR|FATAL|PANIC|CRIT)\s+/
const WARN_RE =
  /(?:\[(?:WARN|WARNING)\]|(?:^|\s)(?:WARN|WARNING):|["']?@?(?:level|lvl)["']?\s*[:=]\s*["']?(?:warn|warning)\b)/i
const BARE_WARN_PREFIX_RE = /^(?:WARN|WARNING)\s+/
const INFO_RE =
  /(?:\[(?:INFO|DEBUG|TRACE)\]|(?:^|\s)(?:INFO|DEBUG|TRACE):|["']?@?(?:level|lvl)["']?\s*[:=]\s*["']?(?:info|debug|trace)\b)/i
const BARE_INFO_PREFIX_RE = /^(?:INFO|DEBUG|TRACE)\s+/

function parseSyslogTimestamp(clean) {
  const sys = SYSLOG_TS_RE.exec(clean)
  if (!sys || !Object.prototype.hasOwnProperty.call(MONTHS, sys[1])) return null
  return {
    month: MONTHS[sys[1]],
    day: Number(sys[2]),
    hour: Number(sys[3]),
    minute: Number(sys[4]),
    second: Number(sys[5]),
    raw: `${sys[1]} ${sys[2]} ${sys[3]}:${sys[4]}:${sys[5]}`,
  }
}

function syslogMs(parts, year) {
  return Date.UTC(year, parts.month, parts.day, parts.hour, parts.minute, parts.second)
}

function defaultSyslogYear(parts, now) {
  const year = now.getUTCFullYear()
  const ms = syslogMs(parts, year)
  return !Number.isNaN(ms) && ms > now.getTime() ? year - 1 : year
}

/** Parse a full ISO or Go timestamp anywhere on the line; returns { ms, raw } or null. */
function extractFullTimestamp(clean) {
  const iso = ISO_TS_RE.exec(clean)
  if (iso) {
    const raw = iso[1]
    // Normalize space separator, comma fractional seconds, and +HHMM offset for Date.parse
    let normalized = raw.replace(' ', 'T').replace(',', '.')
    normalized = normalized.replace(/([+-]\d{2})(\d{2})$/, '$1:$2')
    if (!/[Z+-]\d{2}:\d{2}$/.test(normalized) && !normalized.endsWith('Z')) {
      normalized += 'Z'
    }
    const ms = Date.parse(normalized)
    if (!Number.isNaN(ms)) return { ms, raw }
  }

  const goMatch = GO_TS_RE.exec(clean)
  if (goMatch) {
    const raw = goMatch[1]
    const normalized = raw.replace(/\//g, '-').replace(/\s+/, 'T') + 'Z'
    const ms = Date.parse(normalized)
    if (!Number.isNaN(ms)) return { ms, raw }
  }

  return null
}

/**
 * Extract a timestamp from a raw Vault / journald / syslog / JSON log line.
 * A full timestamp anywhere on the line wins; syslog year inference is used only
 * when the line has no full timestamp of its own.
 * Returns { ms, raw } or null.
 */
export function extractTimestamp(rawLine, refYear = null, { now = new Date() } = {}) {
  const clean = stripAnsi(String(rawLine ?? '')).trim()
  if (!clean) return null

  const full = extractFullTimestamp(clean)
  if (full) return full

  const sys = parseSyslogTimestamp(clean)
  if (sys) {
    const year = refYear ?? defaultSyslogYear(sys, now)
    const ms = syslogMs(sys, year)
    if (!Number.isNaN(ms)) {
      return { ms, raw: sys.raw }
    }
  }

  return null
}

function candidateSyslogYears(parts, prevMs, nextFullMs, now) {
  const years = new Set()
  const addAround = (year) => {
    if (!Number.isFinite(year)) return
    for (let offset = -1; offset <= 1; offset++) years.add(year + offset)
  }
  addAround(defaultSyslogYear(parts, now))
  if (prevMs !== null) addAround(new Date(prevMs).getUTCFullYear())
  if (nextFullMs !== null) addAround(new Date(nextFullMs).getUTCFullYear())
  return [...years]
    .map((year) => ({ year, ms: syslogMs(parts, year) }))
    .filter(({ ms }) => !Number.isNaN(ms))
}

function pickCandidate(candidates, filterFn, chooseFn, target) {
  const matching = candidates.filter(filterFn)
  if (matching.length > 0) return matching.reduce(chooseFn)
  return candidates.reduce((best, current) =>
    Math.abs(current.ms - target) < Math.abs(best.ms - target) ? current : best,
  )
}

const MAX_BRACKET_SKEW_MS = 24 * 60 * 60 * 1000

function maxAssignedMs(assigned) {
  let max = -Infinity
  for (const entry of assigned) {
    if (entry.ms > max) max = entry.ms
  }
  return max
}

function assignRunSyslog(run, direction, now, prevFullMs, nextFullMs, allowSameYearWithinBounds = false) {
  const ascending = direction === 'ascending'
  const assigned = []
  let prevMs = prevFullMs

  // Full-timestamp boundaries are stronger evidence than proximity to one
  // neighbour: do not move a candidate that fits its boundaries months out.
  const fitsFullBounds = (ms) => {
    if (prevFullMs !== null) {
      if (ascending ? ms < prevFullMs : ms > prevFullMs) return false
    }
    if (nextFullMs !== null) {
      if (ascending ? ms > nextFullMs : ms < nextFullMs) return false
    }
    return true
  }
  const fitsFullBoundsWithSkew = (ms) => {
    if (prevFullMs !== null) {
      if (ascending ? ms < prevFullMs - MAX_BRACKET_SKEW_MS : ms > prevFullMs + MAX_BRACKET_SKEW_MS) {
        return false
      }
    }
    if (nextFullMs !== null) {
      if (ascending ? ms > nextFullMs + MAX_BRACKET_SKEW_MS : ms < nextFullMs - MAX_BRACKET_SKEW_MS) {
        return false
      }
    }
    return true
  }

  for (const info of run) {
    const candidates = candidateSyslogYears(info.parts, prevMs, nextFullMs, now)
    const target = prevMs ?? nextFullMs ?? syslogMs(info.parts, defaultSyslogYear(info.parts, now))
    const lowerOk = (c) => prevMs === null || (ascending ? c.ms >= prevMs : c.ms <= prevMs)
    const upperOk = (c) => nextFullMs === null || (ascending ? c.ms <= nextFullMs : c.ms >= nextFullMs)
    let choose
    if (prevMs === null && nextFullMs === null) {
      choose = (a, b) => (Math.abs(b.ms - target) < Math.abs(a.ms - target) ? b : a)
    } else if (ascending) {
      choose = prevMs !== null ? (a, b) => (b.ms < a.ms ? b : a) : (a, b) => (b.ms > a.ms ? b : a)
    } else {
      choose = prevMs !== null ? (a, b) => (b.ms > a.ms ? b : a) : (a, b) => (b.ms < a.ms ? b : a)
    }

    let chosen = pickCandidate(candidates, (c) => lowerOk(c) && upperOk(c), choose, target)
    // If no candidate meets both neighbours, keep the tighter single-neighbour constraint.
    if (!lowerOk(chosen) || !upperOk(chosen)) {
      const lowerOnly = candidates.filter(lowerOk)
      const upperOnly = candidates.filter(upperOk)
      if (prevMs !== null && lowerOnly.length > 0) {
        chosen = pickCandidate(candidates, lowerOk, choose, target)
      } else if (nextFullMs !== null && upperOnly.length > 0) {
        chosen = pickCandidate(candidates, upperOk, choose, target)
      }
    }

    // Order is a preference: a nearby same-year candidate is better than a
    // candidate a year away that only exists to keep the sequence monotonic.
    const anchorYear =
      prevMs !== null
        ? new Date(prevMs).getUTCFullYear()
        : nextFullMs !== null
          ? new Date(nextFullMs).getUTCFullYear()
          : defaultSyslogYear(info.parts, now)
    const sameYear = candidates.find((c) => c.year === anchorYear)
    const neighbour = prevMs ?? nextFullMs
    if (
      sameYear &&
      sameYear !== chosen &&
      neighbour !== null &&
      Math.abs(sameYear.ms - neighbour) < Math.abs(chosen.ms - neighbour) &&
      (allowSameYearWithinBounds ||
        !(fitsFullBounds(chosen.ms) && !fitsFullBoundsWithSkew(sameYear.ms)))
    ) {
      chosen = sameYear
    }

    assigned.push({ ms: chosen.ms, raw: info.parts.raw })
    prevMs = chosen.ms
  }

  let supportCrossing = true
  if (allowSameYearWithinBounds) {
    for (let i = 0; i < assigned.length; i++) {
      if (fitsFullBounds(assigned[i].ms)) continue
      const prev = i > 0 ? assigned[i - 1].ms : null
      const next = i + 1 < assigned.length ? assigned[i + 1].ms : null
      const local =
        (prev !== null && Math.abs(assigned[i].ms - prev) <= MAX_BRACKET_SKEW_MS) ||
        (next !== null && Math.abs(next - assigned[i].ms) <= MAX_BRACKET_SKEW_MS)
      if (!local) {
        supportCrossing = false
        break
      }
    }
  }

  let cost = 0
  let prev = prevFullMs
  for (const ts of assigned) {
    if (prev !== null) cost += Math.abs(ts.ms - prev)
    prev = ts.ms
  }
  if (nextFullMs !== null && prev !== null) cost += Math.abs(nextFullMs - prev)
  return { assigned, cost, supportCrossing }
}

function assignSyslogTimestamps(lineInfos, now) {
  const assigned = new Array(lineInfos.length).fill(null)
  const present = []
  for (let i = 0; i < lineInfos.length; i++) {
    if (lineInfos[i]) present.push(i)
  }

  let p = 0
  while (p < present.length) {
    const index = present[p]
    const info = lineInfos[index]
    if (info.kind === 'full') {
      assigned[index] = info.ts
      p++
      continue
    }

    const start = p
    while (p < present.length && lineInfos[present[p]].kind === 'syslog') p++
    const runIndices = present.slice(start, p)
    const prevIndex = start > 0 ? present[start - 1] : null
    const nextIndex = p < present.length ? present[p] : null
    const prevFullMs =
      prevIndex !== null && lineInfos[prevIndex].kind === 'full' ? lineInfos[prevIndex].ts.ms : null
    const nextFullMs =
      nextIndex !== null && lineInfos[nextIndex].kind === 'full' ? lineInfos[nextIndex].ts.ms : null
    const run = runIndices.map((i) => ({ index: i, parts: lineInfos[i].parts }))

    // Choose the order independently for each run between full timestamps, so
    // a correction inside one bracket cannot flip the order used by another.
    // With one full anchor, also score a nearby same-year correction inside
    // the boundary-preserving choice; keep the strict safeguard for two anchors.
    const singleAnchor = (prevFullMs === null) !== (nextFullMs === null)
    const bestFor = (direction) => {
      const boundary = assignRunSyslog(run, direction, now, prevFullMs, nextFullMs)
      if (!singleAnchor) return boundary
      const corrected = assignRunSyslog(
        run,
        direction,
        now,
        prevFullMs,
        nextFullMs,
        true,
      )
      if (corrected.cost >= boundary.cost) return boundary
      if (corrected.supportCrossing) return corrected
      // A single isolated entry can fail the neighbor check even when the
      // corrected run fits the log's time range. Keep it when the boundary
      // choice moves entries substantially past both now and the full anchor,
      // while the correction stays within a small clock-skew allowance.
      const anchorMs = prevFullMs ?? nextFullMs
      const horizonMs = Math.max(now.getTime(), anchorMs)
      const boundaryMaxMs = maxAssignedMs(boundary.assigned)
      const correctedMaxMs = maxAssignedMs(corrected.assigned)
      if (
        boundaryMaxMs - horizonMs > MAX_BRACKET_SKEW_MS &&
        correctedMaxMs - horizonMs <= MAX_BRACKET_SKEW_MS
      ) {
        return corrected
      }
      return boundary
    }
    const ascending = bestFor('ascending')
    const descending = bestFor('descending')
    const chosen = descending.cost < ascending.cost ? descending : ascending
    for (let k = 0; k < runIndices.length; k++) assigned[runIndices[k]] = chosen.assigned[k]
  }
  return assigned
}

export function classifySeverity(rawLine) {
  const clean = stripAnsi(String(rawLine ?? '')).trim()
  const afterTs = clean.replace(LEADING_TS_PREFIX_RE, '')
  if (ERROR_RE.test(clean) || BARE_ERROR_PREFIX_RE.test(afterTs)) return 'error'
  if (WARN_RE.test(clean) || BARE_WARN_PREFIX_RE.test(afterTs)) return 'warn'
  if (INFO_RE.test(clean) || BARE_INFO_PREFIX_RE.test(afterTs)) return 'info'
  return 'other'
}

function compileResultPatterns(result) {
  const { entry } = result
  if (entry.tier === 2) {
    return entry.patterns.map((msg) => {
      const parts = normalizeLine(msg).split(FORMAT_VERB_RE)
      const escaped = parts.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*?')
      return new RegExp(escaped, 'i')
    })
  }
  return entry.patterns.map((src) => new RegExp(src, 'i'))
}

export function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '0s'
  const totalSec = Math.round(ms / 1000)
  if (totalSec < 60) return `${totalSec}s`
  const days = Math.floor(totalSec / 86400)
  const hours = Math.floor((totalSec % 86400) / 3600)
  const mins = Math.floor((totalSec % 3600) / 60)
  const secs = totalSec % 60
  if (days > 0) return `${days}d ${hours}h`
  if (hours > 0) return `${hours}h ${mins}m`
  return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`
}

export function formatShortTime(ts, includeDate = false) {
  if (!ts) return ''
  const d = new Date(ts.ms)
  if (Number.isNaN(d.getTime())) return ts.raw
  const iso = d.toISOString()
  return includeDate ? `${iso.slice(0, 10)} ${iso.slice(11, 19)}Z` : `${iso.slice(11, 19)}Z`
}

/**
 * Analyze line-level timestamps, severity counts, per-result frequency/first-seen,
 * earliest root-cause candidate ("first in cascade"), and activity histogram buckets.
 */
export function analyzeTimeline(text, results = [], { bucketCount = 16, lineNumbers = null, now = new Date() } = {}) {
  const rawLines = String(text ?? '').split(/\r?\n/)
  // Full timestamps win even when syslog prefixes the line (wrapped Vault logs).
  // Syslog-only lines get a year chosen from nearby full anchors and line order.
  const lineInfos = new Array(rawLines.length).fill(null)
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i]
    if (!raw.trim()) continue
    const clean = stripAnsi(String(raw ?? '')).trim()
    const full = extractFullTimestamp(clean)
    if (full) {
      lineInfos[i] = { kind: 'full', ts: full }
    } else {
      const parts = parseSyslogTimestamp(clean)
      if (parts) lineInfos[i] = { kind: 'syslog', parts }
    }
  }
  // Each run of yearless timestamps is ordered independently between full
  // timestamps, using the bordering full timestamps as evidence.
  const assignedTimestamps = assignSyslogTimestamps(lineInfos, now)
  const compiledResults = results.map((r, rankIdx) => ({
    id: r.entry.id,
    title: r.entry.title,
    subsystem: r.entry.subsystem,
    location: r.entry.location,
    isTier2: r.entry.tier === 2,
    kind: r.entry.kind || 'log',
    rankIdx,
    regexes: compileResultPatterns(r),
    matchedLines: r.matchedLines || [],
    matchedLineSet: new Set(r.matchedLines || []),
    count: 0,
    firstLine: null,
    lastLine: null,
    firstTimestamp: null,
    lastTimestamp: null,
  }))
  const tier1Results = compiledResults.filter((cr) => !cr.isTier2)
  const tier2Results = compiledResults.filter((cr) => cr.isTier2)

  const recordHit = (cr, lineNumber, ts) => {
    cr.count++
    if (cr.firstLine === null) cr.firstLine = lineNumber
    cr.lastLine = lineNumber
    if (ts) {
      if (!cr.firstTimestamp || ts.ms < cr.firstTimestamp.ms) cr.firstTimestamp = ts
      if (!cr.lastTimestamp || ts.ms > cr.lastTimestamp.ms) cr.lastTimestamp = ts
    }
  }

  let totalLines = 0
  let errorLines = 0
  let warnLines = 0
  let infoLines = 0
  let timestampedLines = 0
  let minTs = null
  let maxTs = null

  const parsedEvents = []

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i]
    if (!raw.trim()) continue
    totalLines++
    const lineNumber = lineNumbers ? (lineNumbers[i] ?? (i + 1)) : (i + 1)
    const severity = classifySeverity(raw)
    if (severity === 'error') errorLines++
    else if (severity === 'warn') warnLines++
    else if (severity === 'info') infoLines++

    const ts = assignedTimestamps[i]
    if (ts) {
      timestampedLines++
      if (!minTs || ts.ms < minTs.ms) minTs = ts
      if (!maxTs || ts.ms > maxTs.ms) maxTs = ts
    }

    const norm = compiledResults.length > 0 ? normalizeLine(raw) : ''
    parsedEvents.push({ lineNumber, severity, ts, norm })

    if (compiledResults.length > 0) {
      let tier1Matched = false
      for (const cr of tier1Results) {
        if (cr.regexes.some((re) => re.test(norm))) {
          recordHit(cr, lineNumber, ts)
          tier1Matched = true
        }
      }
      if (!tier1Matched && tier2Results.length > 0) {
        // Mirror matcher.js: Tier 2 only counts lines not covered by Tier 1,
        // and may attribute a wrapped line to both an outer log template and an inner error.
        const exactHits = tier2Results.filter((cr) => cr.matchedLineSet.has(norm))
        if (exactHits.length > 0) {
          for (const cr of exactHits) recordHit(cr, lineNumber, ts)
        } else {
          const findSpan = (cr) => {
            for (const re of cr.regexes) {
              const m = re.exec(norm)
              if (m) return { cr, start: m.index, end: m.index + m[0].length }
            }
            return null
          }
          let logHit = null
          let errHit = null
          for (const cr of tier2Results) {
            if (cr.kind !== 'err' && !logHit) logHit = findSpan(cr)
            else if (cr.kind === 'err' && !errHit) errHit = findSpan(cr)
            if (logHit && errHit) break
          }
          if (logHit && errHit) {
            const overlaps = logHit.start < errHit.end && errHit.start < logHit.end
            if (!overlaps) {
              recordHit(logHit.cr, lineNumber, ts)
              recordHit(errHit.cr, lineNumber, ts)
            } else {
              recordHit(logHit.cr.rankIdx <= errHit.cr.rankIdx ? logHit.cr : errHit.cr, lineNumber, ts)
            }
          } else if (logHit) {
            recordHit(logHit.cr, lineNumber, ts)
          } else if (errHit) {
            recordHit(errHit.cr, lineNumber, ts)
          }
        }
      }
    }
  }

  // Locate multi-line window matches accurately across the full log
  // instead of inventing line 1 / last line as their location.
  const WINDOW = 6
  const windowLimit = parsedEvents.length
  for (const cr of compiledResults) {
    if (cr.count === 0 && cr.matchedLines.length > 0) {
      for (let i = 0; i < windowLimit - 1; i++) {
        const end = Math.min(windowLimit, i + WINDOW)
        const block = parsedEvents.slice(i, end).map((e) => e.norm).join(' ')
        if (!cr.regexes.some((re) => re.test(block))) continue

        // Tighten start and end to the minimal consecutive span matching the error
        // so nearby multiline errors starting in the unused window tail are not skipped.
        let start = i
        while (start + 1 < end) {
          const narrower = parsedEvents.slice(start + 1, end).map((e) => e.norm).join(' ')
          if (cr.regexes.some((re) => re.test(narrower))) start++
          else break
        }
        let matchEnd = end
        while (matchEnd - 1 > start) {
          const narrower = parsedEvents.slice(start, matchEnd - 1).map((e) => e.norm).join(' ')
          if (cr.regexes.some((re) => re.test(narrower))) matchEnd--
          else break
        }
        const ev = parsedEvents[start]
        recordHit(cr, ev.lineNumber, ev.ts)
        i = matchEnd - 1
      }
      if (cr.count === 0) {
        // Fuzzy-only match with no regex location: preserve count without fabricating line numbers
        cr.count = cr.matchedLines.length
      }
    }
  }

  // Determine the earliest-occurring matched error ("first in cascade")
  const locatedMatches = compiledResults.filter((cr) => cr.count > 0 && (cr.firstTimestamp !== null || cr.firstLine !== null))
  let firstErrorId = null
  if (locatedMatches.length > 0) {
    const withTs = locatedMatches.filter((cr) => cr.firstTimestamp !== null)
    const pool = withTs.length > 0 ? withTs : locatedMatches
    const sorted = [...pool].sort((a, b) => {
      if (a.firstTimestamp && b.firstTimestamp && a.firstTimestamp.ms !== b.firstTimestamp.ms) {
        return a.firstTimestamp.ms - b.firstTimestamp.ms
      }
      if (a.firstLine !== null && b.firstLine !== null && a.firstLine !== b.firstLine) {
        return a.firstLine - b.firstLine
      }
      return a.rankIdx - b.rankIdx
    })
    firstErrorId = sorted[0].id
  }

  const byId = {}
  const entries = []
  for (const cr of compiledResults) {
    const stat = {
      id: cr.id,
      title: cr.title,
      subsystem: cr.subsystem,
      location: cr.location,
      count: cr.count,
      firstLine: cr.firstLine,
      lastLine: cr.lastLine,
      firstTimestamp: cr.firstTimestamp,
      lastTimestamp: cr.lastTimestamp,
      isFirstInCascade: cr.id === firstErrorId,
    }
    byId[cr.id] = stat
    if (cr.count > 0) entries.push(stat)
  }

  // Build activity histogram buckets (by time when spanning >= 1s, else by line position)
  const durationMs = minTs && maxTs ? Math.max(0, maxTs.ms - minTs.ms) : 0
  let bucketMode = 'none'
  let buckets = []

  if (timestampedLines >= 2 && durationMs >= 1000) {
    bucketMode = 'time'
    const n = Math.min(bucketCount, Math.max(4, Math.ceil(durationMs / 1000)))
    const span = durationMs / n
    buckets = Array.from({ length: n }, (_, idx) => ({
      index: idx,
      startMs: minTs.ms + idx * span,
      endMs: minTs.ms + (idx + 1) * span,
      total: 0,
      errors: 0,
      warns: 0,
    }))
    for (const ev of parsedEvents) {
      if (!ev.ts) continue
      const idx = Math.min(n - 1, Math.floor((ev.ts.ms - minTs.ms) / span))
      buckets[idx].total++
      if (ev.severity === 'error') buckets[idx].errors++
      else if (ev.severity === 'warn') buckets[idx].warns++
    }
  } else if (parsedEvents.length >= 4) {
    bucketMode = 'lines'
    const n = Math.min(bucketCount, parsedEvents.length)
    const chunkSize = parsedEvents.length / n
    buckets = Array.from({ length: n }, (_, idx) => {
      const startIdx = Math.floor(idx * chunkSize)
      const endIdx = Math.min(parsedEvents.length - 1, Math.floor((idx + 1) * chunkSize) - 1)
      return {
        index: idx,
        startLine: parsedEvents[startIdx]?.lineNumber ?? 1,
        endLine: parsedEvents[Math.max(startIdx, endIdx)]?.lineNumber ?? 1,
        total: 0,
        errors: 0,
        warns: 0,
      }
    })
    for (let i = 0; i < parsedEvents.length; i++) {
      const idx = Math.min(n - 1, Math.floor(i / chunkSize))
      const ev = parsedEvents[i]
      buckets[idx].total++
      if (ev.severity === 'error') buckets[idx].errors++
      else if (ev.severity === 'warn') buckets[idx].warns++
    }
  }

  return {
    totalLines,
    errorLines,
    warnLines,
    infoLines,
    timestampedLines,
    firstTimestamp: minTs,
    lastTimestamp: maxTs,
    durationMs,
    firstErrorId,
    firstError: firstErrorId ? byId[firstErrorId] : null,
    byId,
    entries,
    bucketMode,
    buckets,
  }
}
