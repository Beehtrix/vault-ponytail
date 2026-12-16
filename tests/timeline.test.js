import { describe, expect, it } from 'vitest'
import { analyze } from '../src/matcher.js'
import { analyzeTimeline, classifySeverity, extractTimestamp, formatDuration } from '../src/timeline.js'
import { formatBytes, readLogFile } from '../src/fileLoader.js'
import { buildTicketMarkdown } from '../src/exportMarkdown.js'

describe('extractTimestamp & classifySeverity', () => {
  it('parses ISO-8601, JSON, Go log, and syslog timestamps', () => {
    const iso = extractTimestamp('2024-05-01T10:00:00.123Z [ERROR] core: failed')
    expect(iso?.ms).toBe(Date.parse('2024-05-01T10:00:00.123Z'))

    const json = extractTimestamp('{"@timestamp":"2024-05-01T10:02:05+0000","@level":"error"}')
    expect(json?.ms).toBe(Date.parse('2024-05-01T10:02:05Z'))

    const goLog = extractTimestamp('2024/05/01 10:05:00 [WARN] storage.raft: heartbeat timeout')
    expect(goLog?.ms).toBe(Date.parse('2024-05-01T10:05:00Z'))

    const syslog = extractTimestamp('Nov 26 16:52:01 vault-1 vault[1234]: [ERROR] core: sealed', 2024)
    expect(syslog?.ms).toBe(Date.UTC(2024, 10, 26, 16, 52, 1))

    expect(extractTimestamp('plain line without time')).toBeNull()
  })

  it('classifies severity levels accurately', () => {
    expect(classifySeverity('2024-05-01T10:00:00Z [ERROR] core: boom')).toBe('error')
    expect(classifySeverity('FATAL: cannot start')).toBe('error')
    expect(classifySeverity('{"@level":"warn","@message":"slow"}')).toBe('warn')
    expect(classifySeverity('2024-05-01T10:00:00Z [INFO] core: started')).toBe('info')
    expect(classifySeverity('unleveled output')).toBe('other')
  })

  it('formats durations cleanly', () => {
    expect(formatDuration(12_000)).toBe('12s')
    expect(formatDuration(258_000)).toBe('4m 18s')
    expect(formatDuration(7_500_000)).toBe('2h 5m')
    expect(formatDuration(90_000_000)).toBe('1d 1h')
  })
})

describe('analyzeTimeline', () => {
  it('computes occurrence counts, time span, first-in-cascade, and time buckets', () => {
    const log = [
      '2024-05-01T10:00:00.000Z [INFO]  core: starting Vault server',
      '2024-05-01T10:00:05.000Z [WARN]  storage.raft: heartbeat timeout reached, starting election: last-leader-addr=10.0.0.2:8201',
      '2024-05-01T10:00:10.000Z [ERROR] core: error during forwarded RPC request: error="Get \\"https://vault.example.com:8200/v1/sys/health\\": x509: certificate signed by unknown authority"',
      '2024-05-01T10:00:15.000Z [ERROR] core: error during forwarded RPC request: error="Get \\"https://vault.example.com:8200/v1/sys/health\\": x509: certificate signed by unknown authority"',
      '2024-05-01T10:00:20.000Z [ERROR] core: error during forwarded RPC request: error="Get \\"https://vault.example.com:8200/v1/sys/health\\": x509: certificate signed by unknown authority"',
    ].join('\n')

    const results = analyze(log, { limit: 5 })
    const tl = analyzeTimeline(log, results)

    expect(tl.totalLines).toBe(5)
    expect(tl.infoLines).toBe(1)
    expect(tl.warnLines).toBe(1)
    expect(tl.errorLines).toBe(3)
    expect(tl.durationMs).toBe(20_000)
    expect(tl.bucketMode).toBe('time')
    expect(tl.buckets.length).toBeGreaterThanOrEqual(4)

    // Raft heartbeat timeout happened at 10:00:05 (line 2) before the 3 TLS/forwarding errors at 10:00:10+
    expect(tl.firstErrorId).toBe('raft-heartbeat-election')
    expect(tl.byId['raft-heartbeat-election'].count).toBe(1)
    expect(tl.byId['raft-heartbeat-election'].firstLine).toBe(2)
    expect(tl.byId['raft-heartbeat-election'].isFirstInCascade).toBe(true)

    const tlsOrFwd = tl.byId['tls-unknown-authority'] || tl.byId['ha-forwarding-failed']
    expect(tlsOrFwd.count).toBe(3)
    expect(tlsOrFwd.firstLine).toBe(3)
    expect(tlsOrFwd.lastLine).toBe(5)
  })

  it('falls back to line-position buckets when timestamps are absent', () => {
    const log = [
      '[INFO] core: booting',
      '[INFO] core: listener ready',
      '[WARN] storage.raft: heartbeat timeout reached, starting election',
      '[ERROR] core: failed to unseal: error="AccessDeniedException: key does not exist"',
      '[ERROR] core: failed to unseal: error="AccessDeniedException: key does not exist"',
    ].join('\n')

    const results = analyze(log, { limit: 5 })
    const tl = analyzeTimeline(log, results)
    expect(tl.bucketMode).toBe('lines')
    expect(tl.buckets.length).toBeGreaterThan(0)
    expect(tl.firstErrorId).toBe('raft-heartbeat-election')
  })

  it('finds Tier 2 errors even after thousands of unique INFO lines', () => {
    const infoLines = Array.from({ length: 2000 }, (_, i) =>
      `2024-05-01T10:00:00Z [INFO]  core: processed request id=req-${i}`,
    )
    infoLines.push(
      '2024-05-01T10:05:00Z [ERROR] secrets.system.system_cadac0ac: enable audit mount failed: path=file/ error="file_path is required"',
    )
    const log = infoLines.join('\n')
    const results = analyze(log, { limit: 5 })
    expect(results.some((r) => r.entry.tier === 2 && r.entry.subsystem === 'audit')).toBe(true)
    const tl = analyzeTimeline(log, results)
    expect(tl.totalLines).toBe(2001)
    expect(tl.errorLines).toBe(1)
  })
})

describe('readLogFile', () => {
  it('reads plain text log files and truncates cleanly at newline boundary', async () => {
    const content = 'line 1\nline 2\nline 3\nline 4\n'
    const file = new File([content], 'vault.log', { type: 'text/plain' })

    const full = await readLogFile(file)
    expect(full.name).toBe('vault.log')
    expect(full.gzip).toBe(false)
    expect(full.truncated).toBe(false)
    expect(full.text).toBe(content)

    const capped = await readLogFile(file, { maxBytes: 15 })
    expect(capped.truncated).toBe(true)
    expect(capped.text).toBe('line 1\nline 2')
  })

  it('decompresses .gz log files in-memory and enforces maxBytes cap', async () => {
    const plain = Array.from({ length: 50 }, (_, i) => `2024-05-01T10:00:${String(i).padStart(2, '0')}Z [ERROR] line ${i}`).join('\n')
    const compressedStream = new Blob([plain]).stream().pipeThrough(new CompressionStream('gzip'))
    const compressedBuf = await new Response(compressedStream).arrayBuffer()
    const gzFile = new File([compressedBuf], 'vault-server.log.gz', { type: 'application/gzip' })

    const loaded = await readLogFile(gzFile)
    expect(loaded.gzip).toBe(true)
    expect(loaded.truncated).toBe(false)
    expect(loaded.text).toBe(plain)

    const capped = await readLogFile(gzFile, { maxBytes: 120 })
    expect(capped.gzip).toBe(true)
    expect(capped.truncated).toBe(true)
    expect(capped.text.length).toBeLessThanOrEqual(120)
    expect(capped.text).toContain('line 0')
  })

  it('formats byte sizes cleanly', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KB')
    expect(formatBytes(2.5 * 1024 * 1024)).toBe('2.5 MB')
  })
})

describe('buildTicketMarkdown with timeline & large logs', () => {
  it('includes file name, timeline summary, first-in-cascade, and truncates huge raw logs', () => {
    const lines = [
      '2024-05-01T10:00:00Z [WARN] storage.raft: heartbeat timeout reached, starting election: last-leader-addr=10.0.0.2:8201',
      ...Array.from({ length: 240 }, (_, i) =>
        `2024-05-01T10:01:${String(i % 60).padStart(2, '0')}Z [ERROR] core: error during forwarded RPC request: x509: certificate signed by unknown authority`,
      ),
    ]
    const raw = lines.join('\n')
    const results = analyze(raw, { limit: 3 })
    const timeline = analyzeTimeline(raw, results)
    const { markdown } = buildTicketMarkdown({
      rawInput: raw,
      results,
      vaultVersion: '1.19',
      timeline,
      fileName: 'vault-prod.log.gz',
      redact: true,
    })

    expect(markdown).toContain('**Source file:** `vault-prod.log.gz`')
    expect(markdown).toContain('**Log summary:** 241 lines')
    expect(markdown).toContain('**First error in cascade:**')
    expect(markdown).toContain('×240 occurrences')
    expect(markdown).toContain('... (41 more lines omitted)')
    expect(markdown).not.toContain('10.0.0.2')
  })

  it('redacts truncated PEM private keys at the 200-line export cutoff and sensitive filenames', () => {
    const lines = [
      ...Array.from({ length: 196 }, (_, i) => `2024-05-01T10:00:00Z [INFO] core: line ${i}`),
      '-----BEGIN PRIVATE KEY-----',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCsecretkeydata1',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCsecretkeydata2',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCsecretkeydata3',
      '-----END PRIVATE KEY-----',
    ]
    const raw = lines.join('\n')
    const { markdown } = buildTicketMarkdown({
      rawInput: raw,
      results: [],
      fileName: 'vault 10.0.1.5 alice@example.com.log',
      redact: true,
    })

    expect(markdown).not.toContain('secretkeydata1')
    expect(markdown).not.toContain('secretkeydata2')
    expect(markdown).toContain('[REDACTED_PRIVATE_KEY]')
    expect(markdown).toContain('... (1 more lines omitted)')
    expect(markdown).not.toContain('10.0.1.5')
    expect(markdown).not.toContain('alice@example.com')
    expect(markdown).toContain('[REDACTED_IP]')
    expect(markdown).toContain('[REDACTED_EMAIL]')
  })

  it('recognizes bare uppercase ERROR levels after >1500 INFO lines and locates multiline errors accurately', () => {
    const infoLines = Array.from({ length: 1600 }, (_, i) =>
      `2024-05-01T10:00:00Z INFO core: processed request id=req-${i}`,
    )
    infoLines.push(
      '2024-05-01T10:05:00Z ERROR secrets.system.system_cadac0ac: enable audit mount failed: path=file/ error="file_path is required"',
    )
    const log = infoLines.join('\n')
    const results = analyze(log, { limit: 5 })
    expect(results.some((r) => r.entry.tier === 2 && r.entry.subsystem === 'audit')).toBe(true)
    const tl = analyzeTimeline(log, results)
    expect(tl.errorLines).toBe(1)

    const multilineLog = [
      '2024-05-01T09:00:00Z [INFO] core: starting server',
      '2024-05-01T09:00:01Z [INFO] core: listener ready',
      '2024-05-01T09:05:00Z Error making API request.',
      'Code: 403. Errors:',
      '* permission denied',
    ].join('\n')
    const mlResults = analyze(multilineLog, { limit: 5 })
    const mlTl = analyzeTimeline(multilineLog, mlResults)
    const perm = mlTl.byId['token-permission-denied']
    expect(perm).toBeDefined()
    expect(perm.firstLine).toBeGreaterThanOrEqual(3)
    expect(perm.firstLine).not.toBe(1)
  })

  it('does not treat INFO messages mentioning ERROR as errors, preserves context after quoted PEM header, and counts back-to-back multiline errors', () => {
    expect(classifySeverity('2024-05-01T10:00:00Z [INFO] core: set log level to ERROR for debugging')).toBe('info')

    const quotedPem = [
      '2024-05-01T10:00:00Z [ERROR] pki: expected "-----BEGIN PRIVATE KEY-----" header in payload',
      '2024-05-01T10:00:01Z [INFO] core: follow-up diagnostic context line',
    ].join('\n')
    const { markdown } = buildTicketMarkdown({ rawInput: quotedPem, results: [], redact: true })
    expect(markdown).toContain('[REDACTED_PRIVATE_KEY]')
    expect(markdown).toContain('follow-up diagnostic context line')

    const backToBack = [
      '2024-05-01T09:00:00Z [INFO] core: booting',
      'Code: 403. Errors:',
      '* permission denied',
      'Code: 403. Errors:',
      '* permission denied',
    ].join('\n')
    const bbResults = analyze(backToBack, { limit: 5 })
    const bbTl = analyzeTimeline(backToBack, bbResults)
    expect(bbTl.byId['token-permission-denied'].count).toBe(2)
  })

  it('records first occurrence on line 1 for both outer log wrapper and inner wrapped error', () => {
    const log = [
      '2024-05-01T10:00:00Z [ERROR] secrets.system.system_cadac0ac: enable audit mount failed: path=file/ error="file_path is required"',
      '2024-05-01T10:01:00Z [ERROR] secrets.system.system_cadac0ac: enable audit mount failed: path=file2/ error="custom error"',
    ].join('\n')
    const results = analyze(log, { limit: 5 })
    const tl = analyzeTimeline(log, results)
    const outer = results.find((r) => r.entry.tier === 2 && r.entry.kind === 'log' && /enable audit mount failed/i.test(r.entry.title))
    const inner = results.find((r) => r.entry.tier === 2 && r.entry.kind === 'err' && /file_path is required/i.test(r.entry.title))
    expect(outer).toBeDefined()
    expect(inner).toBeDefined()
    expect(tl.byId[outer.entry.id].firstLine).toBe(1)
    expect(tl.byId[outer.entry.id].count).toBe(2)
    expect(tl.byId[inner.entry.id].firstLine).toBe(1)
    expect(tl.byId[inner.entry.id].count).toBe(1)
  })
})

describe('analyzeTimeline: JSON-format server logs', () => {
  it('places JSON log lines on the timeline with their level, timestamp and matched card', () => {
    const line = (ts, level, module, message, extra = {}) =>
      JSON.stringify({ '@level': level, '@message': message, '@module': module, '@timestamp': ts, ...extra })
    const log = [
      line('2024-05-01T10:00:00.000Z', 'info', 'core', 'security barrier not initialized'),
      line('2024-05-01T10:00:05.000Z', 'error', 'core', 'failed to unseal', { error: 'fetching stored unseal keys failed' }),
      line('2024-05-01T10:00:10.000Z', 'error', 'core', 'failed to unseal', { error: 'fetching stored unseal keys failed' }),
    ].join('\n')
    const results = analyze(log, { limit: Infinity })
    const tl = analyzeTimeline(log, results)
    expect(tl.errorLines).toBe(2)
    expect(tl.infoLines).toBe(1)
    expect(tl.durationMs).toBe(10_000)
    const top = tl.byId[results[0].entry.id]
    expect(top.count).toBe(2)
    expect(top.firstLine).toBe(2)
  })
})

describe('syslog year handling', () => {
  it('keeps a log crossing New Year in order', () => {
    const log = [
      'Dec 31 23:59:58 vault-0 vault[812]: [ERROR] core: a',
      'Jan  1 00:00:02 vault-0 vault[812]: [ERROR] core: b',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2026-01-02T00:00:00Z') })
    expect(tl.durationMs).toBe(4000)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2025, 11, 31, 23, 59, 58))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 0, 1, 0, 0, 2))
  })

  it('dates a December syslog log in the previous year when now is January', () => {
    const ts = extractTimestamp('Dec 20 10:00:00 vault-0 vault[812]: [ERROR] core: boom', null, {
      now: new Date('2026-01-15T00:00:00Z'),
    })
    expect(ts?.ms).toBe(Date.UTC(2025, 11, 20, 10, 0, 0))
    const log = 'Dec 20 10:00:00 vault-0 vault[812]: [ERROR] core: boom'
    const tl = analyzeTimeline(log, [], { now: new Date('2026-01-15T00:00:00Z') })
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2025, 11, 20, 10, 0, 0))
  })

  it('anchors syslog lines to the year of a full timestamp in the same input', () => {
    const log = [
      '2025-12-31T23:59:58.000Z [INFO]  core: starting Vault server',
      'Dec 31 23:59:58 vault-0 vault[812]: [ERROR] core: boom',
    ].join('\n')
    const tl = analyzeTimeline(log, [])
    expect(tl.timestampedLines).toBe(2)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2025, 11, 31, 23, 59, 58))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2025, 11, 31, 23, 59, 58))
  })

  it('handles a full timestamp followed by a syslog line across New Year', () => {
    const log = [
      '2026-12-31T23:59:58Z [ERROR] core: full',
      'Jan  1 00:00:02 vault-0 vault[812]: [ERROR] core: syslog',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2026-12-31T23:59:58Z') })
    expect(tl.timestampedLines).toBe(2)
    expect(tl.durationMs).toBe(4000)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2026, 11, 31, 23, 59, 58))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2027, 0, 1, 0, 0, 2))
  })

  it('handles a syslog line followed by a full timestamp across New Year', () => {
    const log = [
      'Dec 31 23:59:58 vault-0 vault[812]: [ERROR] core: syslog',
      '2027-01-01T00:00:02Z [ERROR] core: full',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2027-01-01T00:00:02Z') })
    expect(tl.timestampedLines).toBe(2)
    expect(tl.durationMs).toBe(4000)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2026, 11, 31, 23, 59, 58))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2027, 0, 1, 0, 0, 2))
  })

  it('places a syslog run bracketed by full timestamps across New Year', () => {
    const log = [
      '2026-12-31T23:59:58Z [INFO] core: start',
      'Jan  1 00:00:00 vault-0 vault[812]: [ERROR] core: a',
      'Jan  1 00:00:02 vault-0 vault[812]: [ERROR] core: b',
      '2027-01-01T00:00:04Z [INFO] core: end',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2027-01-01T12:00:00Z') })
    expect(tl.timestampedLines).toBe(4)
    expect(tl.durationMs).toBe(6000)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2026, 11, 31, 23, 59, 58))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2027, 0, 1, 0, 0, 4))
  })

  it('keeps newest-first journal entries in order across an ordinary month boundary', () => {
    const log = [
      'Oct  1 00:00:02 vault-0 vault[812]: [ERROR] core: newer',
      'Sep 30 23:59:58 vault-0 vault[812]: [ERROR] core: older',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2026-12-16T00:00:00Z') })
    expect(tl.durationMs).toBe(4000)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2026, 8, 30, 23, 59, 58))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 9, 1, 0, 0, 2))
  })

  it('keeps newest-first journal entries in order across New Year', () => {
    const log = [
      'Jan  1 00:00:02 vault-0 vault[812]: [ERROR] core: newer',
      'Dec 31 23:59:58 vault-0 vault[812]: [ERROR] core: older',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2026-01-02T00:00:00Z') })
    expect(tl.durationMs).toBe(4000)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2025, 11, 31, 23, 59, 58))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 0, 1, 0, 0, 2))
  })

  it('keeps a sparse syslog entry inside its full timestamp brackets', () => {
    const log = [
      '2026-06-01T00:00:00Z [INFO] core: start',
      'Jan  1 00:00:00 vault-0 vault[812]: [ERROR] core: middle',
      '2027-01-01T00:00:02Z [INFO] core: end',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2027-01-02T00:00:00Z') })
    expect(tl.timestampedLines).toBe(3)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2026, 5, 1, 0, 0, 0))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2027, 0, 1, 0, 0, 2))
    expect(tl.durationMs).toBe(
      Date.UTC(2027, 0, 1, 0, 0, 2) - Date.UTC(2026, 5, 1, 0, 0, 0),
    )
  })

  it('keeps a four-second New Year reversal before a single January anchor', () => {
    const log = [
      'Jan  1 00:00:02 vault-0 vault[812]: [ERROR] core: newer',
      'Dec 31 23:59:58 vault-0 vault[812]: [ERROR] core: older',
      '2026-01-05T00:00:00Z [INFO] core: anchor',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2026-01-06T00:00:00Z') })
    expect(tl.timestampedLines).toBe(3)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2025, 11, 31, 23, 59, 58))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 0, 5, 0, 0, 0))
    expect(tl.durationMs).toBe(
      Date.UTC(2026, 0, 5, 0, 0, 0) - Date.UTC(2025, 11, 31, 23, 59, 58),
    )
  })

  it('keeps a sparse newest-first run before one anchor from gaining future events', () => {
    const log = [
      '2026-11-01T00:00:00Z [INFO] core: anchor',
      'Oct  1 00:00:00 vault-0 vault[812]: [ERROR] core: oct',
      'Mar  1 00:00:00 vault-0 vault[812]: [ERROR] core: mar',
    ].join('\n')
    const now = new Date('2026-12-16T00:00:00Z')
    const tl = analyzeTimeline(log, [], { now })
    expect(tl.timestampedLines).toBe(3)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2026, 2, 1))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 10, 1))
    expect(tl.lastTimestamp.ms).toBeLessThan(now.getTime())
  })

  it('keeps a sparse older entry from shifting a New Year rollover a year ahead', () => {
    const log = [
      '2025-12-30T00:00:00Z [INFO] core: anchor',
      'Dec 28 00:00:00 vault-0 vault[812]: [ERROR] core: older',
      'Dec 31 23:59:58 vault-0 vault[812]: [ERROR] core: before',
      'Jan  1 00:00:02 vault-0 vault[812]: [ERROR] core: after',
    ].join('\n')
    const now = new Date('2026-01-05T00:00:00Z')
    const tl = analyzeTimeline(log, [], { now })
    expect(tl.timestampedLines).toBe(4)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2025, 11, 28))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 0, 1, 0, 0, 2))
    expect(tl.durationMs).toBe(Date.UTC(2026, 0, 1, 0, 0, 2) - Date.UTC(2025, 11, 28))
    expect(tl.lastTimestamp.ms).toBeLessThan(now.getTime())
  })

  it('handles a large single-anchor sparse rollover without argument overflow', () => {
    const lines = [
      '2025-12-30T00:00:00Z [INFO] core: anchor',
      'Dec 28 00:00:00 vault-0 vault[812]: [ERROR] core: older',
      ...Array.from({ length: 300000 }, () => 'Dec 31 23:59:58'),
      'Jan  1 00:00:02 vault-0 vault[812]: [ERROR] core: after',
    ]
    const now = new Date('2026-01-05T00:00:00Z')
    const tl = analyzeTimeline(lines.join('\n'), [], { now })
    expect(tl.timestampedLines).toBe(lines.length)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2025, 11, 28))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 0, 1, 0, 0, 2))
    expect(tl.durationMs).toBe(Date.UTC(2026, 0, 1, 0, 0, 2) - Date.UTC(2025, 11, 28))
  }, 20000)

  it('keeps an earlier run from gaining future events when a bracket is corrected', () => {
    const log = [
      'Nov 17 00:00:00 vault-0 vault[812]: [ERROR] core: prefix',
      'Mar  1 00:00:00 vault-0 vault[812]: [ERROR] core: before',
      '2025-06-07T00:00:00Z [INFO] core: full1',
      'Jan 25 00:00:00 vault-0 vault[812]: [ERROR] core: middle',
      '2026-01-30T00:00:00Z [INFO] core: full2',
    ].join('\n')
    const now = new Date('2026-02-01T00:00:00Z')
    const results = [
      {
        entry: {
          id: 'middle',
          title: 'middle',
          subsystem: 'core',
          location: 'x',
          tier: 1,
          kind: 'err',
          patterns: ['core: middle'],
        },
        matchedLines: [],
      },
    ]
    const tl = analyzeTimeline(log, results, { now })
    expect(tl.timestampedLines).toBe(5)
    expect(tl.byId.middle.firstTimestamp.ms).toBe(Date.UTC(2026, 0, 25))
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2024, 10, 17))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 0, 30))
    expect(tl.lastTimestamp.ms).toBeLessThan(now.getTime())
  })

  it('keeps a same-day reversal in the same year instead of inventing a rollover', () => {
    const log = [
      'Oct  1 10:00:00 vault-0 vault[812]: [ERROR] core: first',
      'Oct  1 10:00:02 vault-0 vault[812]: [ERROR] core: second',
      'Oct  1 10:00:01 vault-0 vault[812]: [ERROR] core: third',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2026-12-16T00:00:00Z') })
    expect(tl.timestampedLines).toBe(3)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2026, 9, 1, 10, 0, 0))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 9, 1, 10, 0, 2))
    expect(tl.durationMs).toBe(2000)
  })

  it('analyzes a large syslog-only upload without quadratic scans', () => {
    const lines = Array.from(
      { length: 30000 },
      (_, i) =>
        `Oct  1 10:${String(Math.floor(i / 60) % 60).padStart(2, '0')}:${String(i % 60).padStart(2, '0')} vault-0 vault[812]: [ERROR] core: line ${i}`,
    )
    const start = Date.now()
    const tl = analyzeTimeline(lines.join('\n'), [], { now: new Date('2026-12-16T00:00:00Z') })
    expect(tl.timestampedLines).toBe(lines.length)
    expect(Date.now() - start).toBeLessThan(4000)
  }, 15000)

  it('analyzes a large mixed full/syslog upload without quadratic scans', () => {
    const lines = []
    for (let i = 0; i < 30000; i++) {
      if (i % 1000 === 0) {
        lines.push(
          `2026-10-01T10:00:${String(i / 1000).padStart(2, '0')}Z [INFO] core: anchor ${i}`,
        )
      } else {
        lines.push(
          `Oct  1 10:00:${String(i % 60).padStart(2, '0')} vault-0 vault[812]: [ERROR] core: line ${i}`,
        )
      }
    }
    const start = Date.now()
    const tl = analyzeTimeline(lines.join('\n'), [], { now: new Date('2026-12-16T00:00:00Z') })
    expect(tl.timestampedLines).toBe(lines.length)
    expect(Date.now() - start).toBeLessThan(4000)
  }, 15000)

  it('keeps fractional timestamps in syslog-wrapped Vault lines', () => {
    const log = [
      'Dec 31 23:59:58 vault-0 vault[812]: 2026-12-31T23:59:58.125Z [ERROR] core: a',
      'Dec 31 23:59:58 vault-0 vault[812]: 2026-12-31T23:59:58.625Z [ERROR] core: b',
    ].join('\n')
    const tl = analyzeTimeline(log, [], { now: new Date('2027-01-01T00:00:00Z') })
    expect(tl.timestampedLines).toBe(2)
    expect(tl.durationMs).toBe(500)
    expect(tl.firstTimestamp.ms).toBe(Date.UTC(2026, 11, 31, 23, 59, 58, 125))
    expect(tl.lastTimestamp.ms).toBe(Date.UTC(2026, 11, 31, 23, 59, 58, 625))
    expect(extractTimestamp(log.split('\n')[0])?.ms).toBe(Date.UTC(2026, 11, 31, 23, 59, 58, 125))
  })
})
