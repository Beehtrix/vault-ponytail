import { useMemo } from 'react'
import { GENERIC_TRIAGE, inferLogContext } from '../matcher.js'
import { SUBSYSTEM_GUIDANCE } from '../subsystemGuidance.js'
import { rankArticlesForRawLog } from '../articles.js'
import { isVersionedDocUrl, versionizeDocUrl } from '../versionGuidance.js'
import Checklist from './Checklist.jsx'

function NoMatch({ input = '', checkedSteps, onToggleStep, vaultVersion = null }) {
  const { subsystem, httpStatus } = useMemo(() => inferLogContext(input), [input])
  const articles = useMemo(
    () => rankArticlesForRawLog(input, { subsystem, limit: 5 }),
    [input, subsystem],
  )
  const steps = (subsystem && SUBSYSTEM_GUIDANCE[subsystem]?.troubleshooting_steps) || GENERIC_TRIAGE

  return (
    <div className="result-card no-match">
      <header className="card-header">
        <h3>No exact error pattern matched</h3>
        {subsystem && (
          <span className={`badge subsystem-${subsystem}`} title="Inferred from logger or API path">
            {subsystem}
          </span>
        )}
        {httpStatus && <span className="badge">HTTP {httpStatus}</span>}
      </header>
      <p className="summary">
        The pasted text did not match a curated playbook or auto-indexed Vault server log template.
        {subsystem
          ? ` Detected the ${subsystem} subsystem from the log — start with the targeted checks and related KB & docs below.`
          : ' Work through the triage checklist below, or paste the first ERROR line preceding the symptom.'}
      </p>

      {articles.length > 0 && (
        <div className="articles">
          <h4>Related KB &amp; docs (from log keywords)</h4>
          <ol>
            {articles.map(({ article }) => {
              const href = versionizeDocUrl(article.url, vaultVersion)
              const pinned = isVersionedDocUrl(article.url, vaultVersion)
              return (
                <li key={article.url}>
                  <span className={`source-badge source-${article.source}`}>
                    {article.source === 'kb' ? 'KB' : 'Docs'}
                  </span>{' '}
                  <a href={href} target="_blank" rel="noopener noreferrer">{article.title}</a>
                  {pinned && (
                    <span className="version-link-pill" title={`Targets Vault ${vaultVersion}.x documentation archive`}>
                      v{vaultVersion}.x
                    </span>
                  )}
                  {article.section && <span className="article-section"> &mdash; {article.section}</span>}
                </li>
              )
            })}
          </ol>
        </div>
      )}

      <Checklist steps={steps} done={checkedSteps} onToggle={onToggleStep} />
    </div>
  )
}

export default NoMatch
