import { useEffect, useMemo, useRef, useState } from 'react'
import { analyze, appliesTo, catalog, innerErrorIndex, logIndex, VAULT_VERSIONS } from './matcher.js'
import { analyzeTimeline } from './timeline.js'
import { ACCEPTED_EXTENSIONS, formatBytes, readUploadedFile } from './fileLoader.js'
import { buildSampleDebugBundle, inspectBundle, tryInspectStandaloneJson } from './bundleInspector.js'
import { analyzeAuditLog, buildSampleAuditLog, mergeMatchResults } from './auditAnalyzer.js'
import { buildExplorerHash, buildPlaybookHash, parseExplorerHash } from './explorer.js'
import ResultCard from './components/ResultCard.jsx'
import NoMatch from './components/NoMatch.jsx'
import TicketExport from './components/TicketExport.jsx'
import IncidentTimeline from './components/IncidentTimeline.jsx'
import BundleInspector from './components/BundleInspector.jsx'
import AuditTriage from './components/AuditTriage.jsx'
import Explorer from './components/Explorer.jsx'

const TEXTAREA_MAX_CHARS = 200_000

const SAMPLE_IDS = [
  'seal-awskms',
  'seal-mlock',
  'seal-hsm-pkcs11',
  'raft-heartbeat-election',
  'raft-lost-quorum',
  'raft-node-removed',
  'storage-dynamodb',
  'storage-consul-lock-lost',
  'storage-readonly',
  'wal-overloaded',
  'tls-unknown-authority',
  'ha-forwarding-failed',
  'ha-perf-standby-setup',
  'network-listener-bind',
  'token-permission-denied',
  'token-quota-exceeded',
  'auth-kubernetes',
  'auth-approle',
  'auth-sentinel-denied',
  'pki-crl-build',
  'transit-invalid-ciphertext',
  'audit-device-failed',
  'identity-entity-invalid',
  'replication-connection',
  'replication-merkle-corrupted',
  'enterprise-license-error',
  'enterprise-namespace-locked',
]

const CATALOG_SAMPLES = SAMPLE_IDS
  .map((id) => catalog.entries.find((e) => e.id === id))
  .filter(Boolean)
  .map((e) => ({ id: e.id, title: e.title, subsystem: e.subsystem, versions: e.versions, text: e.examples[0] }))

const SAMPLES = [
  ...CATALOG_SAMPLES,
  {
    id: 'multi-error-incident',
    title: 'Multi-error incident log (3 lines)',
    subsystem: 'multi',
    text: [
      '2024-05-01T10:00:00.000Z [ERROR] core: failed to unseal: error="fetching stored unseal keys failed: failed to decrypt keys from storage: AccessDeniedException: The ciphertext refers to a customer master key that does not exist"',
      '2024-05-01T10:00:02.114Z [WARN]  storage.raft: heartbeat timeout reached, starting election: last-leader-addr=10.0.0.2:8201 last-leader-id=vault-2',
      '2024-05-01T10:00:05.302Z [ERROR] core: error during forwarded RPC request: error="Get \\"https://vault.example.com:8200/v1/sys/health\\": x509: certificate signed by unknown authority"',
    ].join('\n'),
  },
]

const subsystems = new Set(catalog.entries.map((e) => e.subsystem))

function App() {
  const [nav, setNav] = useState(() =>
    parseExplorerHash(typeof window !== 'undefined' ? window.location.hash : ''),
  )
  const [navSyncKey, setNavSyncKey] = useState(0)
  const [input, setInput] = useState('')
  const [uploadedFile, setUploadedFile] = useState(null)
  const [bundleReport, setBundleReport] = useState(null)
  const [selectedBundleLog, setSelectedBundleLog] = useState(null)
  const [auditReport, setAuditReport] = useState(null)
  const [fileError, setFileError] = useState(null)
  const [dragActive, setDragActive] = useState(false)
  const [loadingFile, setLoadingFile] = useState(false)
  const [allResults, setAllResults] = useState(null)
  const [serverResults, setServerResults] = useState(null)
  const [limit, setLimit] = useState(5)
  const [runId, setRunId] = useState(0)
  const [vaultVersion, setVaultVersion] = useState(() => VAULT_VERSIONS[VAULT_VERSIONS.length - 1] || null)
  const [sampleFilter, setSampleFilter] = useState('all')
  const [analyzedInput, setAnalyzedInput] = useState('')
  const [checkedById, setCheckedById] = useState({})
  const analyzedText = useRef(null)
  const fileInputRef = useRef(null)

  useEffect(() => {
    const syncFromHash = () => {
      const parsed = parseExplorerHash(window.location.hash)
      setNav((prev) =>
        parsed.view === 'playbook' && prev.view === 'explore'
          ? { ...parsed, tab: prev.tab }
          : parsed,
      )
      if (parsed.view === 'explore') {
        setNavSyncKey((k) => k + 1)
      }
    }
    window.addEventListener('hashchange', syncFromHash)
    window.addEventListener('popstate', syncFromHash)
    return () => {
      window.removeEventListener('hashchange', syncFromHash)
      window.removeEventListener('popstate', syncFromHash)
    }
  }, [])

  const goAnalyze = () => {
    if (window.location.hash) {
      window.history.pushState(null, '', window.location.pathname + window.location.search)
    }
    setNav({ view: 'analyze', playbookId: null, tab: nav.tab || 'playbooks', query: '', filters: {} })
  }

  const goExplore = (nextTab = nav.tab || 'playbooks', nextQuery = '', nextFilters = {}) => {
    const hash = buildExplorerHash({ tab: nextTab, query: nextQuery, filters: nextFilters })
    if (window.location.hash !== hash) window.location.hash = hash
    setNav({ view: 'explore', playbookId: null, tab: nextTab, query: nextQuery, filters: nextFilters })
  }

  const openPlaybook = (id) => {
    const hash = buildPlaybookHash(id)
    if (window.location.hash !== hash) window.location.hash = hash
    setNav((prev) => ({ ...prev, view: 'playbook', playbookId: id }))
  }

  const tryExampleInAnalyzer = (sampleText, targetVersion = null) => {
    setUploadedFile(null)
    setBundleReport(null)
    setSelectedBundleLog(null)
    setFileError(null)
    setInput(sampleText)
    const ver = targetVersion && VAULT_VERSIONS.includes(targetVersion) ? targetVersion : vaultVersion
    if (ver !== vaultVersion) setVaultVersion(ver)
    run(sampleText, true, ver)
    goAnalyze()
  }

  const activeText = uploadedFile?.large ? uploadedFile.text : input
  const results = useMemo(
    () => (allResults ? allResults.slice(0, limit) : null),
    [allResults, limit],
  )

  const applicableSamples = useMemo(
    () => SAMPLES.filter((s) => appliesTo(s, vaultVersion)),
    [vaultVersion],
  )
  const sampleSubsystems = useMemo(
    () => [...new Set(applicableSamples.map((s) => s.subsystem))],
    [applicableSamples],
  )
  const effectiveSampleFilter =
    sampleFilter === 'all' || sampleSubsystems.includes(sampleFilter) ? sampleFilter : 'all'
  const visibleSamples = useMemo(
    () => (effectiveSampleFilter === 'all'
      ? applicableSamples
      : applicableSamples.filter((s) => s.subsystem === effectiveSampleFilter)),
    [applicableSamples, effectiveSampleFilter],
  )

  const lineCount = useMemo(() => activeText.split('\n').filter((l) => l.trim()).length, [activeText])

  const timelineInput = auditReport ? auditReport.nonAuditText : analyzedInput
  const timelineResults = auditReport ? (serverResults || []) : (allResults || [])
  const timeline = useMemo(
    () => (allResults !== null && timelineInput
      ? analyzeTimeline(timelineInput, timelineResults, {
          lineNumbers: auditReport ? auditReport.nonAuditLineNumbers : null,
        })
      : null),
    [timelineInput, timelineResults, allResults, auditReport],
  )
  const spansMultipleDays = Boolean(timeline && timeline.durationMs >= 24 * 60 * 60 * 1000)

  const availableCardIds = useMemo(
    () => new Set((allResults || []).map((r) => r.entry.id)),
    [allResults],
  )

  const run = (text = activeText, fresh = true, ver = vaultVersion) => {
    const audit = analyzeAuditLog(text, { vaultVersion: ver })
    setAuditReport(audit)
    if (audit) {
      const serverMatches = audit.nonAuditText
        ? analyze(audit.nonAuditText, { limit: Infinity, vaultVersion: ver })
        : []
      setServerResults(serverMatches)
      setAllResults(mergeMatchResults(serverMatches, audit.matchedResults))
    } else {
      setServerResults(null)
      setAllResults(analyze(text, { limit: Infinity, vaultVersion: ver }))
    }
    setAnalyzedInput(text)
    if (fresh || text !== analyzedText.current) {
      setRunId((id) => id + 1)
      setCheckedById({})
    }
    analyzedText.current = text
  }

  const clearAll = () => {
    setInput('')
    setUploadedFile(null)
    setBundleReport(null)
    setSelectedBundleLog(null)
    setAuditReport(null)
    setFileError(null)
    setAllResults(null)
    setServerResults(null)
    setAnalyzedInput('')
    setCheckedById({})
    analyzedText.current = null
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  const applyBundledLog = (logEntry, meta) => {
    if (!logEntry) {
      setSelectedBundleLog(null)
      setAuditReport(null)
      setUploadedFile({ ...meta, large: false, text: null })
      setInput('')
      setAllResults(null)
      setServerResults(null)
      setAnalyzedInput('')
      analyzedText.current = null
      return
    }
    const large = logEntry.text.length > TEXTAREA_MAX_CHARS
    setSelectedBundleLog(logEntry.path)
    setUploadedFile({
      ...meta,
      archiveTruncated: Boolean(meta.archiveTruncated ?? meta.truncated),
      truncated: Boolean((meta.archiveTruncated ?? meta.truncated) || logEntry.truncated),
      large,
      text: large ? logEntry.text : null,
    })
    setInput(large ? '' : logEntry.text)
    run(logEntry.text, true, vaultVersion)
  }

  const handleFile = async (file) => {
    if (!file) return
    setFileError(null)
    setLoadingFile(true)
    try {
      const loaded = await readUploadedFile(file)
      if (loaded.kind === 'bundle') {
        const report = inspectBundle(loaded.entries, { name: loaded.name, files: loaded.files })
        setBundleReport(report)
        const meta = {
          name: loaded.name,
          size: loaded.size,
          gzip: loaded.gzip,
          truncated: loaded.truncated,
          isBundle: true,
        }
        applyBundledLog(report.logEntries[0] || null, meta)
        return
      }

      const standaloneBundle = tryInspectStandaloneJson(loaded.name, loaded.text)
      if (standaloneBundle) {
        setBundleReport(standaloneBundle)
        const meta = {
          name: loaded.name,
          size: loaded.size,
          gzip: loaded.gzip,
          truncated: loaded.truncated,
          isBundle: true,
        }
        applyBundledLog(null, meta)
        return
      }

      setBundleReport(null)
      setSelectedBundleLog(null)
      const large = loaded.text.length > TEXTAREA_MAX_CHARS
      setUploadedFile({
        name: loaded.name,
        size: loaded.size,
        gzip: loaded.gzip,
        truncated: loaded.truncated,
        large,
        text: large ? loaded.text : null,
      })
      setInput(large ? '' : loaded.text)
      run(loaded.text, true, vaultVersion)
    } catch (err) {
      setFileError(err?.message || 'Could not read file.')
    } finally {
      setLoadingFile(false)
      if (fileInputRef.current) fileInputRef.current.value = ''
    }
  }

  const selectBundleLog = (path) => {
    if (!bundleReport) return
    const entry = bundleReport.logEntries.find((le) => le.path === path)
    if (!entry) return
    applyBundledLog(entry, {
      name: uploadedFile?.name || bundleReport.summary.bundleName,
      size: uploadedFile?.size || 0,
      gzip: Boolean(uploadedFile?.gzip),
      truncated: Boolean(uploadedFile?.archiveTruncated),
      archiveTruncated: Boolean(uploadedFile?.archiveTruncated),
      isBundle: true,
    })
  }

  const loadSampleBundle = () => {
    setFileError(null)
    const report = buildSampleDebugBundle()
    setBundleReport(report)
    const totalBytes = report.files.reduce((sum, f) => sum + (f.size || 0), 0)
    applyBundledLog(report.logEntries[0] || null, {
      name: report.summary.bundleName,
      size: totalBytes,
      gzip: true,
      truncated: false,
      isBundle: true,
    })
  }

  const toggleStep = (cardId, stepIndex) => {
    setCheckedById((prev) => {
      const cur = prev[cardId] ? [...prev[cardId]] : []
      cur[stepIndex] = !cur[stepIndex]
      return { ...prev, [cardId]: cur }
    })
  }

  const loadSampleAudit = () => {
    setUploadedFile(null)
    setBundleReport(null)
    setSelectedBundleLog(null)
    setFileError(null)
    const sample = buildSampleAuditLog()
    setInput(sample)
    run(sample)
  }

  const loadSample = (sample) => {
    setUploadedFile(null)
    setBundleReport(null)
    setSelectedBundleLog(null)
    setFileError(null)
    setInput(sample.text)
    run(sample.text)
  }

  const scrollToCard = (cardId) => {
    const idx = allResults ? allResults.findIndex((r) => r.entry.id === cardId) : -1
    if (idx >= limit) {
      setLimit(Math.max(10, idx + 1))
      setTimeout(() => {
        const el = document.getElementById(`card-${cardId}`)
        if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
      }, 0)
      return
    }
    const el = document.getElementById(`card-${cardId}`)
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <svg className="logo" viewBox="0 0 64 64" aria-hidden="true">
            <polygon points="32,4 60,58 4,58" fill="#ffd814" />
            <path d="M32 22c8 6 10 16 4 26" stroke="#1d1f27" strokeWidth="5" fill="none" strokeLinecap="round" />
          </svg>
          <div>
            <h1>Vault Ponytail</h1>
            <p className="tagline">Paste or drop Vault logs. Find out whether to look inside Vault or outside it.</p>
          </div>
        </div>
        <div className="header-right">
          <nav className="mode-nav" aria-label="Application mode">
            <button
              type="button"
              className={`mode-btn ${nav.view === 'analyze' ? 'active' : ''}`}
              onClick={goAnalyze}
            >
              Analyze logs
            </button>
            <button
              type="button"
              className={`mode-btn ${nav.view !== 'analyze' ? 'active' : ''}`}
              onClick={() => goExplore(nav.tab)}
            >
              Explore playbooks &amp; KB
            </button>
          </nav>
          <div className="catalog-stats">
            {catalog.entries.length} playbooks &middot; {logIndex.entries.length.toLocaleString()} logs &middot; {innerErrorIndex.entries.length.toLocaleString()} inner errors &middot; {subsystems.size} subsystems
          </div>
        </div>
      </header>

      {nav.view !== 'analyze' ? (
        <main className="explorer-main">
          <Explorer
            tab={nav.tab}
            onTabChange={(nextTab, nextQuery = '') => goExplore(nextTab, nextQuery)}
            initialQuery={nav.query}
            initialFilters={nav.filters}
            navSyncKey={navSyncKey}
            selectedPlaybookId={nav.view === 'playbook' ? nav.playbookId : null}
            onSelectPlaybook={openPlaybook}
            onBackToList={({ tab, query, filters } = {}) => goExplore(tab || nav.tab, query || '', filters || {})}
            onTryExample={tryExampleInAnalyzer}
            checkedById={checkedById}
            onToggleStep={toggleStep}
            vaultVersion={vaultVersion}
          />
        </main>
      ) : (
      <main className="main">
        <section
          className={`input-panel ${dragActive ? 'drag-active' : ''}`}
          onDragOver={(e) => { e.preventDefault(); setDragActive(true) }}
          onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setDragActive(false) }}
          onDrop={(e) => {
            e.preventDefault()
            setDragActive(false)
            const file = e.dataTransfer?.files?.[0]
            if (file) handleFile(file)
          }}
        >
          <div className="input-header">
            <label htmlFor="log-input" className="panel-title">Vault log output</label>
            <input
              ref={fileInputRef}
              type="file"
              accept={ACCEPTED_EXTENSIONS.join(',')}
              style={{ display: 'none' }}
              onChange={(e) => handleFile(e.target.files?.[0])}
            />
            <button
              type="button"
              className="upload-btn"
              onClick={() => fileInputRef.current?.click()}
              disabled={loadingFile}
              title="Upload or drag & drop a .log, .txt, .json, .gz, or vault debug / hcdiag .tar.gz bundle (processed locally in your browser)"
            >
              {loadingFile ? 'Reading...' : 'Upload log / bundle'}
            </button>
          </div>

          {fileError && <div className="file-error" role="alert">{fileError}</div>}

          {uploadedFile && (
            <div className="file-pill">
              <span>
                <strong>{uploadedFile.name}</strong> ({formatBytes(uploadedFile.size)}
                {uploadedFile.gzip ? ', gzip' : ''}
                {uploadedFile.truncated ? ', first 10 MB' : ''})
              </span>
              <button type="button" className="file-pill-clear" onClick={clearAll} title="Remove file">
                ✕
              </button>
            </div>
          )}

          {uploadedFile?.large ? (
            <div className="large-file-box">
              <p>
                Loaded <strong>{uploadedFile.name}</strong> ({lineCount.toLocaleString()} lines).
              </p>
              <p>
                Raw text editor is paused for large files to keep the browser fast. Drop another file or click Clear to paste text.
              </p>
            </div>
          ) : (
            <textarea
              id="log-input"
              className="log-input"
              value={input}
              onChange={(e) => { setInput(e.target.value); if (uploadedFile) setUploadedFile(null) }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) run()
              }}
              placeholder={'2024-05-01T10:00:00.000Z [ERROR] core: failed to unseal: error="..."\n\nPaste Vault server logs, JSON audit.log lines, journalctl, or CLI/API errors — or drag & drop a .log, .gz, vault debug / hcdiag .tar.gz bundle, or server_status.json file here.'}
              spellCheck={false}
            />
          )}

          <div className="input-actions">
            <button className="analyze-btn" onClick={() => run()} disabled={!activeText.trim()}>
              Analyze
            </button>
            <label className="limit">
              Vault
              <select value={vaultVersion || ''} onChange={(e) => { const ver = e.target.value; setVaultVersion(ver); if (allResults) run(activeText, false, ver) }}>
                {VAULT_VERSIONS.map((v) => <option key={v} value={v}>{v}.x</option>)}
              </select>
            </label>
            <label className="limit">
              Show top
              <select value={limit} onChange={(e) => { const n = Number(e.target.value); setLimit(n); if (allResults && activeText !== analyzedText.current) run(activeText, false) }}>
                {[3, 5, 10, ...(limit > 10 ? [limit] : [])].map((n) => <option key={n} value={n}>{n}</option>)}
              </select>
            </label>
            <button className="clear-btn" onClick={clearAll} disabled={!activeText && !uploadedFile && !bundleReport}>
              Clear
            </button>
            <span className="hint">{lineCount.toLocaleString()} line{lineCount === 1 ? '' : 's'} &middot; Ctrl/Cmd+Enter</span>
          </div>
          <div className="samples">
            <div className="samples-header">
              <span>Try a sample ({visibleSamples.length}):</span>
              <select
                className="sample-filter"
                aria-label="Filter samples by subsystem"
                value={effectiveSampleFilter}
                onChange={(e) => setSampleFilter(e.target.value)}
              >
                <option value="all">All subsystems ({applicableSamples.length})</option>
                {sampleSubsystems.map((sub) => (
                  <option key={sub} value={sub}>{sub}</option>
                ))}
              </select>
            </div>
            <div className="sample-list">
              <button type="button" className="sample-btn sample-btn-bundle" onClick={loadSampleBundle}>
                <span className="sample-sub subsystem-bundle">bundle</span>
                Sample vault debug bundle
              </button>
              <button type="button" className="sample-btn sample-btn-audit" onClick={loadSampleAudit}>
                <span className="sample-sub subsystem-audit-sample">audit</span>
                Sample JSON audit log (403 &amp; lockout)
              </button>
              {visibleSamples.map((s) => (
                <button key={s.id} className="sample-btn" onClick={() => loadSample(s)}>
                  <span className={`sample-sub subsystem-${s.subsystem}`}>{s.subsystem}</span>
                  {s.title}
                </button>
              ))}
            </div>
          </div>
        </section>

        <section className="results-panel" aria-live="polite">
          {results === null && !bundleReport && (
            <div className="placeholder">
              <h2>Where should I look?</h2>
              <p>
                Each match tells you whether the cause is most likely <span className="loc loc-internal">Internal</span> to
                Vault, <span className="loc loc-external">External</span> (storage backend, KMS/HSM, network, IAM), or{' '}
                <span className="loc loc-both">Both</span>, followed by an ordered checklist. Drop a{' '}
                <code>vault debug</code> / <code>hcdiag</code> <code>.tar.gz</code> bundle or diagnostic JSON to inspect cluster health.
              </p>
            </div>
          )}
          {(results || bundleReport || auditReport) && (
            <TicketExport
              rawInput={analyzedInput}
              results={results || []}
              vaultVersion={vaultVersion}
              checkedById={checkedById}
              timeline={timeline}
              fileName={uploadedFile?.name || null}
              bundle={bundleReport}
              audit={auditReport}
            />
          )}
          {bundleReport && (
            <BundleInspector
              bundle={bundleReport}
              selectedLogPath={selectedBundleLog}
              onSelectLog={selectBundleLog}
            />
          )}
          {auditReport && (
            <AuditTriage
              audit={auditReport}
              onSelectPlaybook={scrollToCard}
              availableCardIds={availableCardIds}
            />
          )}
          {results && timeline && (!auditReport || auditReport.nonAuditText) && (uploadedFile || timeline.totalLines >= 2) && (
            <IncidentTimeline
              timeline={timeline}
              uploadedFile={uploadedFile}
              onSelectError={scrollToCard}
            />
          )}
          {results && results.length === 0 && !(auditReport && auditReport.errorCount === 0 && !auditReport.nonAuditText) && (
            <NoMatch
              key={runId}
              input={analyzedInput}
              checkedSteps={checkedById.__nomatch__}
              onToggleStep={(i) => toggleStep('__nomatch__', i)}
              vaultVersion={vaultVersion}
            />
          )}
          {results && results.length > 0 && (
            <>
              <h2 className="panel-title">{results.length} ranked match{results.length === 1 ? '' : 'es'}</h2>
              {results.map((r, i) => (
                <ResultCard
                  key={`${runId}-${r.entry.id}`}
                  result={r}
                  rank={i + 1}
                  defaultOpen={i === 0}
                  checkedSteps={checkedById[r.entry.id]}
                  onToggleStep={(stepIdx) => toggleStep(r.entry.id, stepIdx)}
                  timelineStat={timeline?.byId?.[r.entry.id]}
                  showFirstBadge={results.length > 1}
                  spansMultipleDays={spansMultipleDays}
                  vaultVersion={vaultVersion}
                />
              ))}
            </>
          )}
        </section>
      </main>
      )}

      <footer className="footer">
        Catalog seeded from error strings in{' '}
        <a href="https://github.com/hashicorp/vault" target="_blank" rel="noreferrer">hashicorp/vault</a> and related
        HashiCorp libraries. Runs entirely in your browser; nothing you paste leaves the page.
      </footer>
    </div>
  )
}

export default App
