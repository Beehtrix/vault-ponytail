import { useMemo, useState } from 'react'
import Checklist from './Checklist.jsx'
import { rankArticles } from '../articles.js'
import { formatShortTime } from '../timeline.js'
import { buildPlaybookUrl } from '../explorer.js'
import { getVersionCaveats, isVersionedDocUrl, versionizeDocUrl } from '../versionGuidance.js'

const LOCATION_LABEL = { internal: 'Internal', external: 'External', both: 'Both' }
const LOCATION_HINT = {
  internal: 'Most likely a Vault configuration, state or usage problem.',
  external: 'Most likely outside Vault: storage, KMS/HSM, network, IAM or the client.',
  both: 'Could be Vault itself or a dependency; check both columns.',
}

function ResultCard({
  result,
  rank,
  defaultOpen,
  checkedSteps,
  onToggleStep,
  timelineStat,
  showFirstBadge = false,
  spansMultipleDays = false,
  referenceMode = false,
  vaultVersion = null,
}) {
  const { entry, confidence, matchedLines } = result
  const [open, setOpen] = useState(defaultOpen)
  const [copiedLink, setCopiedLink] = useState(false)
  const articles = useMemo(
    () => rankArticles(entry, matchedLines.join('\n')),
    [entry, matchedLines],
  )
  const caveats = useMemo(() => getVersionCaveats(entry, vaultVersion), [entry, vaultVersion])

  const copyLink = () => {
    const url = buildPlaybookUrl(entry.id)
    navigator.clipboard?.writeText(url).then(() => {
      setCopiedLink(true)
      setTimeout(() => setCopiedLink(false), 1500)
    })
  }

  return (
    <article id={`card-${entry.id}`} className={`result-card loc-border-${entry.location}`}>
      <header className="card-header">
        {!referenceMode && rank !== null && <span className="rank">#{rank}</span>}
        <span className={`badge subsystem-${entry.subsystem}`}>{entry.subsystem}</span>
        {entry.enterprise && (
          <span className="badge enterprise" title="Vault Enterprise feature or error">Enterprise</span>
        )}
        {entry.tier === 2 && (
          <span
            className="badge auto-indexed"
            title={
              entry.kind === 'err'
                ? 'Matched from auto-extracted Vault inner wrapped error index (fmt.Errorf / errors.New)'
                : 'Matched from auto-extracted Vault server log index'
            }
          >
            {entry.kind === 'err' ? 'Inner error' : 'Auto-indexed'}
          </span>
        )}
        <span className={`loc loc-${entry.location}`} title={LOCATION_HINT[entry.location]}>
          {LOCATION_LABEL[entry.location]}
        </span>
        {showFirstBadge && timelineStat?.isFirstInCascade && (
          <span className="badge first-cascade-badge" title="Earliest matched error in this log — likely root cause before downstream errors">
            First in cascade
          </span>
        )}
        {timelineStat && timelineStat.count > 1 && (
          <span className="badge count-badge" title={`Matched ${timelineStat.count.toLocaleString()} lines in this log`}>
            ×{timelineStat.count.toLocaleString()}
          </span>
        )}
        {entry.versions && (
          <span className="badge version" title="This error only exists in these Vault versions">
            v{entry.versions.since ? `≥${entry.versions.since}` : ''}{entry.versions.until ? `–${entry.versions.until}` : ''}
          </span>
        )}
        <h3>{entry.title}</h3>
        {!referenceMode && (
          <span className="confidence" title="Match confidence">
            <span className="confidence-bar"><span style={{ width: `${confidence}%` }} /></span>
            {confidence}%
          </span>
        )}
        <button
          type="button"
          className="copy-link-btn"
          onClick={copyLink}
          title={`Copy shareable link (#playbook=${entry.id})`}
        >
          {copiedLink ? 'Copied link' : 'Copy link'}
        </button>
      </header>

      <p className="summary">{entry.summary}</p>

      {caveats.length > 0 && (
        <div className="version-caveats" role="note" aria-label={`Vault ${vaultVersion}.x behavior caveats`}>
          <div className="version-caveats-title">Version caveats (Vault {vaultVersion}.x)</div>
          <ul>
            {caveats.map((c) => (
              <li key={c.id}>
                <span className="version-caveat-tag">{c.tag}</span> {c.note}
              </li>
            ))}
          </ul>
        </div>
      )}

      {timelineStat && (timelineStat.firstTimestamp || timelineStat.firstLine) && (
        <div className="occurrence-meta">
          {timelineStat.firstTimestamp && (
            <span>First seen: <strong>{formatShortTime(timelineStat.firstTimestamp, spansMultipleDays)}</strong></span>
          )}
          {timelineStat.lastTimestamp && timelineStat.firstTimestamp && timelineStat.lastTimestamp.ms > timelineStat.firstTimestamp.ms && (
            <span>Last seen: <strong>{formatShortTime(timelineStat.lastTimestamp, spansMultipleDays)}</strong></span>
          )}
          {timelineStat.firstLine && (
            <span>Line <strong>{timelineStat.firstLine.toLocaleString()}</strong></span>
          )}
        </div>
      )}

      {!referenceMode && matchedLines.length === 0 && (
        <div className="matched">
          <span className="label">Partial match:</span>
          <span className="muted">no exact pattern matched; most words of a known error appear in the input.</span>
        </div>
      )}
      {matchedLines.length > 0 && (
        <div className="matched">
          <span className="label">{referenceMode ? 'Example:' : 'Matched:'}</span>
          <code>{matchedLines[0].length > 220 ? `${matchedLines[0].slice(0, 220)}...` : matchedLines[0]}</code>
        </div>
      )}

      <div className="causes">
        <div className="cause-col">
          <h4>Inside Vault</h4>
          {entry.internal_causes.length ? (
            <ul>{entry.internal_causes.map((c, i) => <li key={i}>{c}</li>)}</ul>
          ) : (
            <p className="muted">No common Vault-internal cause.</p>
          )}
        </div>
        <div className="cause-col">
          <h4>Outside Vault</h4>
          {entry.external_causes.length ? (
            <ul>{entry.external_causes.map((c, i) => <li key={i}>{c}</li>)}</ul>
          ) : (
            <p className="muted">No common external cause.</p>
          )}
        </div>
      </div>

      <button className="toggle" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        {open ? '▾' : '▸'} Troubleshooting checklist ({entry.troubleshooting_steps.length} steps)
      </button>
      <div hidden={!open}>
        <Checklist steps={entry.troubleshooting_steps} done={checkedSteps} onToggle={onToggleStep} />
      </div>

      {articles.length > 0 && (
        <div className="articles">
          <h4>Related KB &amp; docs</h4>
          <ol>
            {articles.map(({ article }) => {
              const href = versionizeDocUrl(article.url, vaultVersion)
              const pinned = isVersionedDocUrl(article.url, vaultVersion)
              return (
                <li key={article.url}>
                  <span className={`article-tag article-tag-${article.source}`}>
                    {article.source === 'kb' ? 'KB' : 'Docs'}
                  </span>
                  <a href={href} target="_blank" rel="noopener noreferrer">{article.title}</a>
                  {pinned && (
                    <span className="version-link-pill" title={`Targets Vault ${vaultVersion}.x documentation archive`}>
                      v{vaultVersion}.x
                    </span>
                  )}
                  {article.source !== 'kb' && (
                    <span className="muted article-section">{article.section}</span>
                  )}
                </li>
              )
            })}
          </ol>
        </div>
      )}

      <div className="references">
        {entry.references.map((r) => (
          <a key={r.url} href={versionizeDocUrl(r.url, vaultVersion)} target="_blank" rel="noopener noreferrer">
            {r.title}
          </a>
        ))}
      </div>
    </article>
  )
}

export default ResultCard
