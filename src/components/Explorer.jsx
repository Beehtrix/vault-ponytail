import { useEffect, useMemo, useRef, useState } from 'react'
import { VAULT_VERSIONS, cmpVersion } from '../matcher.js'
import { isVersionedDocUrl, versionizeDocUrl } from '../versionGuidance.js'
import {
  ARTICLE_SECTIONS,
  EXPLORER_COUNTS,
  INDEXED_LOG_SUBSYSTEMS,
  PLAYBOOK_SUBSYSTEMS,
  buildExplorerHash,
  buildPlaybookUrl,
  findPlaybookById,
  searchArticles,
  searchIndexedLogs,
  searchPlaybooks,
} from '../explorer.js'
import ResultCard from './ResultCard.jsx'

const LOCATION_LABEL = { internal: 'Internal', external: 'External', both: 'Both' }
const PAGE_SIZE = 30

function CopyLinkButton({ playbookId, label = 'Copy link', className = 'copy-link-btn' }) {
  const [copied, setCopied] = useState(false)
  const handleCopy = (e) => {
    e.stopPropagation()
    const url = buildPlaybookUrl(playbookId)
    navigator.clipboard?.writeText(url).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    })
  }
  return (
    <button
      type="button"
      className={className}
      onClick={handleCopy}
      onKeyDown={(e) => e.stopPropagation()}
      title={`Copy shareable link (#playbook=${playbookId})`}
    >
      {copied ? 'Copied link' : label}
    </button>
  )
}

function Explorer({
  tab = 'playbooks',
  onTabChange,
  initialQuery = '',
  initialFilters = {},
  navSyncKey = 0,
  selectedPlaybookId = null,
  onSelectPlaybook,
  onBackToList,
  onTryExample,
  checkedById = {},
  onToggleStep,
  vaultVersion = null,
}) {
  const [query, setQuery] = useState(initialQuery)
  const [subsystem, setSubsystem] = useState(initialFilters.subsystem || 'all')
  const [location, setLocation] = useState(initialFilters.location || 'all')
  const [level, setLevel] = useState(initialFilters.level || 'all')
  const [logKind, setLogKind] = useState(initialFilters.kind || 'all')
  const [enterpriseOnly, setEnterpriseOnly] = useState(Boolean(initialFilters.enterpriseOnly))
  const [versionFilter, setVersionFilter] = useState(initialFilters.versionFilter || 'all')
  const [articleSource, setArticleSource] = useState(initialFilters.articleSource || 'all')
  const [articleSection, setArticleSection] = useState(initialFilters.articleSection || 'all')
  const [visibleCount, setVisibleCount] = useState(PAGE_SIZE)
  const skipNextHashSyncRef = useRef(false)

  useEffect(() => {
    if (navSyncKey === 0) return
    skipNextHashSyncRef.current = true
    setQuery(initialQuery)
    setSubsystem(initialFilters.subsystem || 'all')
    setLocation(initialFilters.location || 'all')
    setLevel(initialFilters.level || 'all')
    setLogKind(initialFilters.kind || 'all')
    setEnterpriseOnly(Boolean(initialFilters.enterpriseOnly))
    setVersionFilter(initialFilters.versionFilter || 'all')
    setArticleSource(initialFilters.articleSource || 'all')
    setArticleSection(initialFilters.articleSection || 'all')
    setVisibleCount(PAGE_SIZE)
  }, [navSyncKey]) // eslint-disable-line react-hooks/exhaustive-deps

  const availableSubsystems = tab === 'playbooks' ? PLAYBOOK_SUBSYSTEMS : INDEXED_LOG_SUBSYSTEMS
  const effectiveSubsystem =
    subsystem === 'all' || availableSubsystems.includes(subsystem) ? subsystem : 'all'

  const activeFilters = useMemo(
    () => ({
      subsystem: effectiveSubsystem,
      location,
      level,
      kind: logKind,
      enterpriseOnly,
      versionFilter,
      articleSource,
      articleSection,
    }),
    [effectiveSubsystem, location, level, logKind, enterpriseOnly, versionFilter, articleSource, articleSection],
  )

  useEffect(() => {
    if (skipNextHashSyncRef.current) {
      skipNextHashSyncRef.current = false
      return
    }
    if (selectedPlaybookId || typeof window === 'undefined') return
    const nextHash = buildExplorerHash({ tab, query, filters: activeFilters })
    if (window.location.hash !== nextHash) {
      window.history.replaceState(
        null,
        '',
        window.location.pathname + window.location.search + nextHash,
      )
    }
  }, [selectedPlaybookId, tab, query, activeFilters, navSyncKey])

  const selectedEntry = useMemo(
    () => (selectedPlaybookId ? findPlaybookById(selectedPlaybookId) : null),
    [selectedPlaybookId],
  )

  const handleBackToList = () => {
    onBackToList?.({ tab, query, filters: activeFilters })
  }

  const switchTab = (nextTab) => {
    setVisibleCount(PAGE_SIZE)
    setSubsystem('all')
    setLocation('all')
    setLevel('all')
    setLogKind('all')
    setEnterpriseOnly(false)
    setVersionFilter('all')
    setArticleSource('all')
    setArticleSection('all')
    onTabChange?.(nextTab, query)
  }

  const resetFilters = () => {
    setQuery('')
    setSubsystem('all')
    setLocation('all')
    setLevel('all')
    setLogKind('all')
    setEnterpriseOnly(false)
    setVersionFilter('all')
    setArticleSource('all')
    setArticleSection('all')
    setVisibleCount(PAGE_SIZE)
  }

  const filteredPlaybooks = useMemo(
    () => (tab === 'playbooks' && !selectedPlaybookId
      ? searchPlaybooks({
          query,
          subsystem: effectiveSubsystem,
          location,
          enterpriseOnly,
          vaultVersion: versionFilter === 'all' ? null : versionFilter,
        })
      : []),
    [tab, selectedPlaybookId, query, effectiveSubsystem, location, enterpriseOnly, versionFilter],
  )

  const filteredLogs = useMemo(
    () => (tab === 'logs' && !selectedPlaybookId
      ? searchIndexedLogs({ query, subsystem: effectiveSubsystem, location, level, kind: logKind, enterpriseOnly })
      : []),
    [tab, selectedPlaybookId, query, effectiveSubsystem, location, level, logKind, enterpriseOnly],
  )

  const filteredArticles = useMemo(
    () => (tab === 'articles' && !selectedPlaybookId
      ? searchArticles({ query, source: articleSource, section: articleSection })
      : []),
    [tab, selectedPlaybookId, query, articleSource, articleSection],
  )

  if (selectedPlaybookId) {
    if (!selectedEntry) {
      return (
        <section className="explorer-wrap" aria-label="Playbook not found">
          <div className="explorer-detail-bar">
            <button type="button" className="explorer-back-btn" onClick={handleBackToList}>
              ← Back to Explorer
            </button>
          </div>
          <div className="explorer-not-found">
            <h2>Playbook not found</h2>
            <p>
              No curated playbook or auto-indexed log matched ID <code>{selectedPlaybookId}</code>.
            </p>
            <button type="button" className="analyze-btn" onClick={handleBackToList}>
              Browse all playbooks &amp; KB
            </button>
          </div>
        </section>
      )
    }

    const sampleText = selectedEntry.examples?.[0] || ''
    const baseVersion = versionFilter !== 'all' ? versionFilter : vaultVersion
    let detailVersion = baseVersion
    if (selectedEntry.versions && baseVersion) {
      if (selectedEntry.versions.since && cmpVersion(baseVersion, selectedEntry.versions.since) < 0) {
        detailVersion = selectedEntry.versions.since
      } else if (selectedEntry.versions.until && cmpVersion(baseVersion, selectedEntry.versions.until) > 0) {
        detailVersion = selectedEntry.versions.until
      }
    }
    return (
      <section className="explorer-wrap" aria-label={`Playbook: ${selectedEntry.title}`}>
        <div className="explorer-detail-bar">
          <button type="button" className="explorer-back-btn" onClick={handleBackToList}>
            ← Back to Explorer
          </button>
          <div className="explorer-detail-actions">
            <CopyLinkButton playbookId={selectedEntry.id} label="Copy shareable link" />
            {sampleText && onTryExample && (
              <button
                type="button"
                className="analyze-btn explorer-try-btn"
                onClick={() => onTryExample(sampleText, detailVersion)}
              >
                Try example in Analyzer
              </button>
            )}
          </div>
        </div>
        <ResultCard
          key={selectedEntry.id}
          result={{
            entry: selectedEntry,
            confidence: 100,
            matchedLines: sampleText ? [sampleText] : [],
          }}
          rank={null}
          defaultOpen={true}
          referenceMode={true}
          vaultVersion={detailVersion}
          checkedSteps={checkedById[selectedEntry.id]}
          onToggleStep={(stepIdx) => onToggleStep?.(selectedEntry.id, stepIdx)}
        />
      </section>
    )
  }

  const hasActiveFilters = Boolean(
    query.trim() ||
    effectiveSubsystem !== 'all' ||
    location !== 'all' ||
    level !== 'all' ||
    logKind !== 'all' ||
    enterpriseOnly ||
    versionFilter !== 'all' ||
    articleSource !== 'all' ||
    articleSection !== 'all',
  )

  const currentTotal =
    tab === 'playbooks'
      ? filteredPlaybooks.length
      : tab === 'logs'
        ? filteredLogs.length
        : filteredArticles.length

  const visiblePlaybooks = filteredPlaybooks.slice(0, visibleCount)
  const visibleLogs = filteredLogs.slice(0, visibleCount)
  const visibleArticles = filteredArticles.slice(0, visibleCount)

  return (
    <section className="explorer-wrap" aria-label="Playbook and KB Explorer">
      <div className="explorer-top">
        <div className="explorer-tabs" role="tablist" aria-label="Explorer sections">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'playbooks'}
            className={`explorer-tab ${tab === 'playbooks' ? 'active' : ''}`}
            onClick={() => switchTab('playbooks')}
          >
            Playbooks <span className="explorer-tab-count">{EXPLORER_COUNTS.playbooks}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'logs'}
            className={`explorer-tab ${tab === 'logs' ? 'active' : ''}`}
            onClick={() => switchTab('logs')}
          >
            Auto-indexed logs{' '}
            <span className="explorer-tab-count">{EXPLORER_COUNTS.indexedLogs.toLocaleString()}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'articles'}
            className={`explorer-tab ${tab === 'articles' ? 'active' : ''}`}
            onClick={() => switchTab('articles')}
          >
            KB &amp; Docs{' '}
            <span className="explorer-tab-count">{EXPLORER_COUNTS.articles.toLocaleString()}</span>
          </button>
        </div>

        <div className="explorer-controls">
          <input
            type="search"
            className="explorer-search"
            aria-label="Search playbooks, indexed logs, and KB articles"
            placeholder={
              tab === 'playbooks'
                ? 'Search playbooks by error, cause, command, or ID (e.g. quorum, mlock, wal-overloaded)...'
                : tab === 'logs'
                  ? `Search ${EXPLORER_COUNTS.indexedLogs.toLocaleString()} server log & inner error templates...`
                  : `Search ${EXPLORER_COUNTS.kbArticles.toLocaleString()} IBM Support KB articles & ${EXPLORER_COUNTS.docArticles.toLocaleString()} official Vault docs...`
            }
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setVisibleCount(PAGE_SIZE)
            }}
          />

          {tab !== 'articles' && (
            <>
              <select
                className="explorer-select"
                aria-label="Filter by subsystem"
                value={effectiveSubsystem}
                onChange={(e) => {
                  setSubsystem(e.target.value)
                  setVisibleCount(PAGE_SIZE)
                }}
              >
                <option value="all">All subsystems</option>
                {availableSubsystems.map((sub) => (
                  <option key={sub} value={sub}>{sub}</option>
                ))}
              </select>

              <select
                className="explorer-select"
                aria-label="Filter by cause location"
                value={location}
                onChange={(e) => {
                  setLocation(e.target.value)
                  setVisibleCount(PAGE_SIZE)
                }}
              >
                <option value="all">All causes</option>
                <option value="internal">Internal (Vault)</option>
                <option value="external">External</option>
                <option value="both">Both</option>
              </select>

              {tab === 'playbooks' && (
                <select
                  className="explorer-select"
                  aria-label="Filter by Vault version"
                  value={versionFilter}
                  onChange={(e) => {
                    setVersionFilter(e.target.value)
                    setVisibleCount(PAGE_SIZE)
                  }}
                >
                  <option value="all">All versions</option>
                  {VAULT_VERSIONS.map((v) => (
                    <option key={v} value={v}>Vault {v}.x</option>
                  ))}
                </select>
              )}

              {tab === 'logs' && (
                <>
                  <select
                    className="explorer-select"
                    aria-label="Filter by template type"
                    value={logKind}
                    onChange={(e) => {
                      setLogKind(e.target.value)
                      setVisibleCount(PAGE_SIZE)
                    }}
                  >
                    <option value="all">Logs &amp; inner errors</option>
                    <option value="log">Server logs ({EXPLORER_COUNTS.serverLogs.toLocaleString()})</option>
                    <option value="err">Inner errors ({EXPLORER_COUNTS.innerErrors.toLocaleString()})</option>
                  </select>
                  <select
                    className="explorer-select"
                    aria-label="Filter by log level"
                    value={level}
                    onChange={(e) => {
                      setLevel(e.target.value)
                      setVisibleCount(PAGE_SIZE)
                    }}
                  >
                    <option value="all">All levels</option>
                    <option value="error">ERROR</option>
                    <option value="warn">WARN</option>
                  </select>
                </>
              )}

              <label className="explorer-checkbox">
                <input
                  type="checkbox"
                  checked={enterpriseOnly}
                  onChange={(e) => {
                    setEnterpriseOnly(e.target.checked)
                    setVisibleCount(PAGE_SIZE)
                  }}
                />
                Enterprise only
              </label>
            </>
          )}

          {tab === 'articles' && (
            <>
              <select
                className="explorer-select"
                aria-label="Filter by article source"
                value={articleSource}
                onChange={(e) => {
                  setArticleSource(e.target.value)
                  setVisibleCount(PAGE_SIZE)
                }}
              >
                <option value="all">All sources ({EXPLORER_COUNTS.articles.toLocaleString()})</option>
                <option value="kb">IBM Support KB ({EXPLORER_COUNTS.kbArticles})</option>
                <option value="docs">Official Vault Docs ({EXPLORER_COUNTS.docArticles})</option>
              </select>

              <select
                className="explorer-select"
                aria-label="Filter by documentation section"
                value={articleSection}
                onChange={(e) => {
                  setArticleSection(e.target.value)
                  setVisibleCount(PAGE_SIZE)
                }}
              >
                <option value="all">All sections</option>
                {ARTICLE_SECTIONS.map((sec) => (
                  <option key={sec} value={sec}>{sec}</option>
                ))}
              </select>
            </>
          )}

          {hasActiveFilters && (
            <button type="button" className="clear-btn explorer-reset-btn" onClick={resetFilters}>
              Reset
            </button>
          )}
        </div>

        <div className="explorer-result-meta">
          Showing {Math.min(visibleCount, currentTotal).toLocaleString()} of{' '}
          <strong>{currentTotal.toLocaleString()}</strong>{' '}
          {tab === 'playbooks'
            ? `playbook${currentTotal === 1 ? '' : 's'}`
            : tab === 'logs'
              ? `auto-indexed log${currentTotal === 1 ? '' : 's'}`
              : `article${currentTotal === 1 ? '' : 's'}`}
        </div>
      </div>

      {currentTotal === 0 && (
        <div className="explorer-empty">
          No matching entries. Try broadening your search or resetting filters.
        </div>
      )}

      {tab === 'playbooks' && visiblePlaybooks.length > 0 && (
        <div className="explorer-grid">
          {visiblePlaybooks.map((entry) => (
            <div
              key={entry.id}
              className={`explorer-card loc-border-${entry.location}`}
              onClick={() => onSelectPlaybook?.(entry.id)}
              onKeyDown={(e) => {
                if (e.target !== e.currentTarget) return
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onSelectPlaybook?.(entry.id)
                }
              }}
              role="button"
              tabIndex={0}
            >
              <div className="explorer-card-head">
                <span className={`badge subsystem-${entry.subsystem}`}>{entry.subsystem}</span>
                {entry.enterprise && <span className="badge enterprise">Enterprise</span>}
                <span className={`loc loc-${entry.location}`}>{LOCATION_LABEL[entry.location]}</span>
                {entry.versions && (
                  <span className="badge version">
                    v{entry.versions.since ? `≥${entry.versions.since}` : ''}{entry.versions.until ? `–${entry.versions.until}` : ''}
                  </span>
                )}
              </div>
              <h3 className="explorer-card-title">{entry.title}</h3>
              <p className="explorer-card-summary">{entry.summary}</p>
              <div className="explorer-card-foot">
                <code className="explorer-card-id">{entry.id}</code>
                <span className="explorer-card-steps">
                  {entry.troubleshooting_steps.length} steps
                </span>
                <CopyLinkButton playbookId={entry.id} />
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === 'logs' && visibleLogs.length > 0 && (
        <div className="explorer-list">
          {visibleLogs.map((rec) => (
            <div
              key={rec.id}
              className="explorer-list-row"
              onClick={() => onSelectPlaybook?.(rec.id)}
              onKeyDown={(e) => {
                if (e.target !== e.currentTarget) return
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onSelectPlaybook?.(rec.id)
                }
              }}
              role="button"
              tabIndex={0}
            >
              <div className="explorer-list-badges">
                <span className={`badge subsystem-${rec.subsystem}`}>{rec.subsystem}</span>
                {rec.kind === 'err' ? (
                  <span className="badge auto-indexed" title="Wrapped inner error (fmt.Errorf / errors.New)">INNER</span>
                ) : (
                  <span className={`explorer-level-tag level-${rec.level}`}>{rec.level.toUpperCase()}</span>
                )}
                {rec.enterprise && <span className="badge enterprise">Enterprise</span>}
                <span className={`loc loc-${rec.location}`}>{LOCATION_LABEL[rec.location]}</span>
              </div>
              <code className="explorer-log-msg">{rec.message}</code>
              <CopyLinkButton playbookId={rec.id} />
            </div>
          ))}
        </div>
      )}

      {tab === 'articles' && visibleArticles.length > 0 && (
        <div className="explorer-list">
          {visibleArticles.map((article) => {
            const targetVer = versionFilter !== 'all' ? versionFilter : vaultVersion
            const href = versionizeDocUrl(article.url, targetVer)
            const pinned = isVersionedDocUrl(article.url, targetVer)
            return (
              <a
                key={article.url}
                className="explorer-article-row"
                href={href}
                target="_blank"
                rel="noopener noreferrer"
              >
                <span className={`article-tag article-tag-${article.source}`}>
                  {article.source === 'kb' ? 'KB' : 'Docs'}
                </span>
                <span className="explorer-article-title">{article.title}</span>
                {pinned && (
                  <span className="version-link-pill" title={`Targets Vault ${targetVer}.x documentation archive`}>
                    v{targetVer}.x
                  </span>
                )}
                {article.section && (
                  <span className="explorer-article-section">{article.section}</span>
                )}
                <span className="explorer-ext-arrow" aria-hidden="true">↗</span>
              </a>
            )
          })}
        </div>
      )}

      {currentTotal > visibleCount && (
        <div className="explorer-more-wrap">
          <button
            type="button"
            className="clear-btn explorer-more-btn"
            onClick={() => setVisibleCount((c) => c + PAGE_SIZE)}
          >
            Show {Math.min(PAGE_SIZE, currentTotal - visibleCount)} more ({(currentTotal - visibleCount).toLocaleString()} remaining)
          </button>
        </div>
      )}
    </section>
  )
}

export default Explorer
