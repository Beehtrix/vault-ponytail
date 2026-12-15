import { rankArticles, rankArticlesForRawLog } from './articles.js'
import { GENERIC_TRIAGE, inferLogContext } from './matcher.js'
import { SUBSYSTEM_GUIDANCE } from './subsystemGuidance.js'
import { formatRedactionSummary, redactText } from './redact.js'
import { formatDuration, formatShortTime } from './timeline.js'
import { getVersionCaveats, versionizeDocUrl } from './versionGuidance.js'

const LOCATION_LABEL = { internal: 'Internal (Vault)', external: 'External (infra/client)', both: 'Both (Vault & external)' }
const MAX_EXPORT_LOG_LINES = 200

function safeFence(text) {
  const runs = String(text ?? '').match(/`{3,}/g)
  const maxLen = runs ? Math.max(...runs.map((r) => r.length)) : 2
  return '`'.repeat(Math.max(3, maxLen + 1))
}

function escapeMarkdownInline(text) {
  return String(text ?? '')
    .replace(/\r?\n+/g, ' ')
    .replace(/([\\`*_{}[\]()<>#!|])/g, '\\$1')
}

function safeInlineCode(text) {
  return String(text ?? '').replace(/\r?\n+/g, ' ').replace(/`/g, "'")
}

function formatChecklist(steps, doneFlags = []) {
  return steps.map((s, i) => {
    const mark = doneFlags[i] ? 'x' : ' '
    const cmd = s.command ? ` — \`${s.command}\`` : ''
    return `- [${mark}] ${s.step}${cmd}`
  })
}

export function buildTicketMarkdown({
  rawInput = '',
  results = [],
  vaultVersion = null,
  checkedById = {},
  redact = true,
  timeline = null,
  fileName = null,
  bundle = null,
  audit = null,
} = {}) {
  const rawStr = String(rawInput ?? '')
  const rawAllLines = rawStr.split(/\r?\n/)
  const omittedCount = Math.max(0, rawAllLines.length - MAX_EXPORT_LOG_LINES)
  const exportLogHead = omittedCount > 0
    ? rawAllLines.slice(0, MAX_EXPORT_LOG_LINES).join('\n')
    : rawStr
  const redactedHead = redact ? redactText(exportLogHead) : { text: exportLogHead, counts: {}, total: 0 }
  const totalCounts = { ...redactedHead.counts }
  let totalRedacted = redactedHead.total
  const scrub = (s, countHits = false) => {
    const str = String(s ?? '')
    if (!redact) return str
    const res = redactText(str)
    if (countHits && res.total > 0) {
      totalRedacted += res.total
      for (const [k, v] of Object.entries(res.counts)) {
        totalCounts[k] = (totalCounts[k] || 0) + v
      }
    }
    return res.text
  }
  const redactedInput = {
    text: omittedCount > 0
      ? `${redactedHead.text}\n... (${omittedCount.toLocaleString()} more lines omitted)`
      : redactedHead.text,
  }
  const spansMultipleDays = Boolean(timeline && timeline.durationMs >= 24 * 60 * 60 * 1000)

  const bundleLines = []
  if (bundle) {
    const { summary, findings } = bundle
    bundleLines.push(`### Debug Bundle Inspection (${summary.bundleType})`)
    const meta = [
      summary.vaultVersion ? `Vault ${summary.vaultVersion}` : null,
      summary.clusterName ? `cluster \`${scrub(summary.clusterName, true).replace(/`/g, "'")}\`` : null,
      summary.hostname ? `host \`${scrub(summary.hostname, true).replace(/`/g, "'")}\`` : null,
      summary.storageType ? `storage: ${summary.storageType}` : null,
      summary.sealed !== null ? (summary.sealed ? 'SEALED' : 'unsealed') : null,
    ].filter(Boolean)
    if (meta.length > 0) {
      bundleLines.push(`*${meta.join(' · ')}*`)
      bundleLines.push('')
    }
    if (findings.length > 0) {
      for (const f of findings) {
        const tag = f.severity.toUpperCase()
        const cmd = f.command ? ` — \`${f.command}\`` : ''
        const title = escapeMarkdownInline(scrub(f.title, true))
        const detail = escapeMarkdownInline(scrub(f.detail, true))
        bundleLines.push(`- **[${tag}] (${f.subsystem}) ${title}:** ${detail}${cmd}`)
      }
      bundleLines.push('')
    }
  }

  const auditLines = []
  if (audit) {
    auditLines.push('### Vault JSON Audit Log Error Triage')
    if (audit.errorCount === 0) {
      auditLines.push(`*Parsed ${audit.totalRequests.toLocaleString()} audit request${audit.totalRequests === 1 ? '' : 's'} with 0 errors.*`)
      auditLines.push('')
    } else {
      if (audit.alerts.length > 0) {
        auditLines.push('**Burst & anomaly alerts:**')
        for (const a of audit.alerts) {
          const tag = a.severity.toUpperCase()
          const title = escapeMarkdownInline(scrub(a.title, true))
          const detail = escapeMarkdownInline(scrub(a.detail, true))
          const cmd = a.command ? ` — \`${safeInlineCode(scrub(a.command, true))}\`` : ''
          auditLines.push(`- **[${tag}] ${title}:** ${detail}${cmd}`)
        }
        auditLines.push('')
      }
      if (audit.topIps.length > 0) {
        const ipList = audit.topIps
          .slice(0, 5)
          .map((item) => `\`${safeInlineCode(scrub(item.key, true))}\` (×${item.count.toLocaleString()})`)
          .join(', ')
        auditLines.push(`**Top failing client IPs:** ${ipList}`)
      }
      if (audit.topPaths.length > 0) {
        const pathList = audit.topPaths
          .slice(0, 5)
          .map((item) => `\`${safeInlineCode(scrub(item.key, true))}\` (×${item.count.toLocaleString()})`)
          .join(', ')
        auditLines.push(`**Top failing paths:** ${pathList}`)
      }
      auditLines.push('')
      auditLines.push('**Top error groups:**')
      for (const g of audit.errorGroups.slice(0, 10)) {
        const path = safeInlineCode(scrub(g.path, true))
        const err = escapeMarkdownInline(scrub(g.error, true))
        const topIp = g.topIps[0] ? safeInlineCode(scrub(g.topIps[0].key, true)) : 'unknown'
        const principal = g.topPrincipals[0] ? escapeMarkdownInline(scrub(g.topPrincipals[0].key, true)) : 'unauthenticated'
        const pb = g.playbook ? ` → *${escapeMarkdownInline(g.playbook.title)}*` : ''
        auditLines.push(`- **×${g.count.toLocaleString()}** \`${path}\` — ${err} (client: \`${topIp}\`, principal: ${principal})${pb}`)
      }
      auditLines.push('')
    }
  }

  const lines = []
  lines.push('## Vault Ponytail Triage Report')
  lines.push('')
  if (fileName) {
    lines.push(`- **Source file:** \`${scrub(fileName).replace(/`/g, "'")}\``)
  }
  if (bundle) {
    const c = bundle.counts
    lines.push(`- **Bundle:** ${bundle.summary.bundleType} (${c.critical} critical · ${c.warning} warning · ${c.ok} healthy)`)
  }
  if (audit) {
    lines.push(
      `- **Audit log:** ${audit.totalRequests.toLocaleString()} requests · ${audit.errorCount.toLocaleString()} errors (${audit.uniquePaths.toLocaleString()} paths · ${audit.uniqueIps.toLocaleString()} client IPs)`,
    )
  }
  lines.push(`- **Vault version:** ${vaultVersion ? `${vaultVersion}.x` : 'All versions'}`)
  lines.push(`- **Matches found:** ${results.length}`)
  if (timeline && timeline.totalLines > 0) {
    const parts = [`${timeline.totalLines.toLocaleString()} lines`]
    if (timeline.errorLines > 0) parts.push(`${timeline.errorLines.toLocaleString()} ERROR`)
    if (timeline.warnLines > 0) parts.push(`${timeline.warnLines.toLocaleString()} WARN`)
    if (timeline.firstTimestamp && timeline.lastTimestamp) {
      const range = timeline.durationMs > 0
        ? `${formatShortTime(timeline.firstTimestamp, spansMultipleDays)} → ${formatShortTime(timeline.lastTimestamp, spansMultipleDays)} (${formatDuration(timeline.durationMs)})`
        : formatShortTime(timeline.firstTimestamp, spansMultipleDays)
      parts.push(range)
    }
    lines.push(`- **Log summary:** ${parts.join(' · ')}`)
    if (timeline.firstError && results.length > 1) {
      const fe = timeline.firstError
      const loc = [
        fe.firstTimestamp ? formatShortTime(fe.firstTimestamp, spansMultipleDays) : null,
        fe.firstLine ? `line ${fe.firstLine}` : null,
        fe.count > 1 ? `×${fe.count.toLocaleString()}` : null,
      ].filter(Boolean).join(', ')
      lines.push(`- **First error in cascade:** ${fe.title}${loc ? ` (${loc})` : ''}`)
    }
  }
  if (redact) {
    lines.push(
      totalRedacted > 0
        ? `- **Redaction:** Enabled (${formatRedactionSummary(totalCounts)})`
        : '- **Redaction:** Enabled (no sensitive values detected)',
    )
  } else {
    lines.push('- **Redaction:** Disabled (verify no tokens/IPs remain before sharing)')
  }
  lines.push('')

  if (bundleLines.length > 0) {
    lines.push(...bundleLines)
  }
  if (auditLines.length > 0) {
    lines.push(...auditLines)
  }

  if (results.length > 0) {
    results.forEach((r, idx) => {
      const { entry, confidence, matchedLines } = r
      const stat = timeline?.byId?.[entry.id]
      const badges = [
        entry.subsystem,
        LOCATION_LABEL[entry.location] || entry.location,
        ...(entry.enterprise ? ['Enterprise'] : []),
        ...(entry.tier === 2 ? [entry.kind === 'err' ? 'Inner error' : 'Auto-indexed'] : []),
        ...(stat?.isFirstInCascade && results.length > 1 ? ['First in cascade'] : []),
        ...(stat && stat.count > 1 ? [`×${stat.count.toLocaleString()} occurrences`] : []),
        `${confidence}% match`,
      ]
      lines.push(`### #${idx + 1} ${entry.title}`)
      lines.push(`*${badges.join(' · ')}*`)
      lines.push('')
      lines.push(entry.summary)
      lines.push('')

      const caveats = getVersionCaveats(entry, vaultVersion)
      if (caveats.length > 0) {
        lines.push(`**Version caveats (Vault ${vaultVersion}.x):**`)
        caveats.forEach((c) => lines.push(`- **${c.tag}:** ${c.note}`))
        lines.push('')
      }

      if (stat && (stat.firstTimestamp || stat.firstLine)) {
        const meta = [
          stat.firstTimestamp ? `first seen ${formatShortTime(stat.firstTimestamp, spansMultipleDays)}` : null,
          stat.lastTimestamp && stat.firstTimestamp && stat.lastTimestamp.ms > stat.firstTimestamp.ms
            ? `last seen ${formatShortTime(stat.lastTimestamp, spansMultipleDays)}`
            : null,
          stat.firstLine ? `line ${stat.firstLine}` : null,
        ].filter(Boolean)
        lines.push(`**Timeline:** ${meta.join(' · ')}`)
        lines.push('')
      }

      if (matchedLines.length > 0) {
        const snippet = scrub(matchedLines[0])
        lines.push(`**Matched line:** \`${snippet.replace(/`/g, "'")}\``)
        lines.push('')
      }

      if (entry.internal_causes.length > 0) {
        lines.push('**Inside Vault causes:**')
        entry.internal_causes.forEach((c) => lines.push(`- ${c}`))
        lines.push('')
      }
      if (entry.external_causes.length > 0) {
        lines.push('**Outside Vault causes:**')
        entry.external_causes.forEach((c) => lines.push(`- ${c}`))
        lines.push('')
      }

      lines.push('**Troubleshooting checklist:**')
      lines.push(...formatChecklist(entry.troubleshooting_steps, checkedById[entry.id]))
      lines.push('')

      const articles = rankArticles(entry, matchedLines.join('\n'), { limit: 4 })
      if (articles.length > 0) {
        lines.push('**Related KB & docs:**')
        articles.forEach(({ article }) => {
          const tag = article.source === 'kb' ? 'KB' : 'Docs'
          lines.push(`- [${tag}] [${article.title}](${versionizeDocUrl(article.url, vaultVersion)})`)
        })
        lines.push('')
      }
    })
  } else if ((!bundle || rawStr.trim()) && !(audit && audit.errorCount === 0)) {
    const { subsystem, httpStatus } = inferLogContext(rawInput)
    const steps = (subsystem && SUBSYSTEM_GUIDANCE[subsystem]?.troubleshooting_steps) || GENERIC_TRIAGE
    const articles = rankArticlesForRawLog(rawInput, { subsystem, limit: 5 })

    lines.push('### No exact error pattern matched')
    const meta = [
      ...(subsystem ? [`Inferred subsystem: ${subsystem}`] : []),
      ...(httpStatus ? [`HTTP ${httpStatus}`] : []),
    ]
    if (meta.length > 0) {
      lines.push(`*${meta.join(' · ')}*`)
      lines.push('')
    }
    lines.push('**Triage checklist:**')
    lines.push(...formatChecklist(steps, checkedById.__nomatch__))
    lines.push('')

    if (articles.length > 0) {
      lines.push('**Related KB & docs (from log keywords):**')
      articles.forEach(({ article }) => {
        const tag = article.source === 'kb' ? 'KB' : 'Docs'
        lines.push(`- [${tag}] [${article.title}](${versionizeDocUrl(article.url, vaultVersion)})`)
      })
      lines.push('')
    }
  }

  const trimmedLog = redactedInput.text.trim()
  if (trimmedLog) {
    const fence = safeFence(trimmedLog)
    lines.push(`### Input log${redact ? ' (redacted)' : ''}`)
    lines.push('')
    lines.push(`${fence}text`)
    lines.push(trimmedLog)
    lines.push(fence)
  }

  return {
    markdown: lines.join('\n').trimEnd() + '\n',
    redaction: { counts: totalCounts, total: totalRedacted },
  }
}
