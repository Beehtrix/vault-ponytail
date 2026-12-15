// Client-side redaction for Vault logs before pasting into tickets (Jira, Zendesk, Slack).
// Runs in a fixed order from most-specific (PEM keys, JWTs, Vault tokens, ARNs) to generic (IPs, emails).

// Value half of a `key: value` / `key=value` secret: a double- or single-quoted string (kept on one line),
// or a bare word. Never re-redacts a value that is already a [REDACTED_*] placeholder.
const SECRET_VALUE = String.raw`(?:("(?!\[REDACTED_)(?:\\.|[^"\\\r\n])+("|$))|('(?!\[REDACTED_)(?:\\.|[^'\\\r\n])+('|$))|(?!\[REDACTED_|["'])([^\s"',}]+))`

function replaceSecretValue(_, prefix, dq, dqEnd, sq, sqEnd) {
  if (dq) return `${prefix}"[REDACTED_SECRET]${dqEnd}`
  if (sq) return `${prefix}'[REDACTED_SECRET]${sqEnd}`
  const isJsonKey = /^"[^"]+"\s*:\s*$/.test(prefix)
  return isJsonKey ? `${prefix}"[REDACTED_SECRET]"` : `${prefix}[REDACTED_SECRET]`
}

// Field names whose value is always a secret, in any `key: value` / `key=value` form.
const SECRET_KEYS = [
  'VAULT_TOKEN', 'client_token', 'secret_id', 'client_secret', 'password', 'passwd', 'api_key',
  'access_key', 'private_key', 'secret_key', 'secret_access_key', 'aws_secret_access_key',
  'unseal_key', 'recovery_key', 'consul_token',
]

const UNSEAL_KEY = '[REDACTED_UNSEAL_KEY]'

// Matches consecutive comma-separated JSON strings inside `[...`, stopping before any non-array token
// (e.g. a subsequent JSON log line after a truncated array) while allowing `]` inside quoted strings
// such as earlier `[REDACTED_*]` placeholders. A string cut off by a truncated paste ends at the line
// break (or the end of the input), so a partial key share or token is still redacted.
const JSON_STRING_ARRAY_BODY = String.raw`[ \t\r\n]*(?:(?:"(?:\\.|[^"\\\r\n])*"[ \t\r\n]*,[ \t\r\n]*)*(?:"(?:\\.|[^"\\\r\n])*(?:"|(?=[\r\n])|$)[ \t\r\n]*,?[ \t\r\n]*)?)`

const JSON_STRING_TOKEN_RE = /"(?:\\.|[^"\\\r\n])*("|(?=[\r\n])|$)/g

function redactJsonStringArray(open, body, close, placeholder) {
  const next = body.replace(JSON_STRING_TOKEN_RE, (match, end) =>
    match.startsWith('"[REDACTED_') ? match : `"${placeholder}${end}`,
  )
  return `${open}${next}${close}`
}

function countUnredactedJsonStrings(body) {
  return (body.match(JSON_STRING_TOKEN_RE) || []).filter((s) => !s.startsWith('"[REDACTED_')).length
}

const RULES = [
  {
    // `vault operator init` text output: "Unseal Key 1: <b64>" / "Recovery Key 1: <b64>"
    key: 'unseal_key',
    label: 'unseal key',
    re: /^([ \t]*(?:Unseal|Recovery) Key \d+:[ \t]*)(?!\[REDACTED_)\S+/gim,
    replace: (_, prefix) => `${prefix}${UNSEAL_KEY}`,
  },
  {
    // `vault operator init -format=json`: one count per key in the array (including truncated arrays)
    key: 'unseal_key',
    label: 'unseal key',
    re: new RegExp(String.raw`("(?:unseal|recovery)_keys_(?:b64|hex)"\s*:\s*\[)(${JSON_STRING_ARRAY_BODY})(\]?)`, 'gi'),
    replace: (_, open, body, close) => redactJsonStringArray(open, body, close, UNSEAL_KEY),
    count: (_, open, body) => countUnredactedJsonStrings(body),
  },
  {
    // A key share typed on the command line: `vault operator unseal [flags] <key>` (bare or quoted)
    key: 'unseal_key',
    label: 'unseal key',
    re: /(\bvault[ \t]+operator[ \t]+unseal(?:[ \t]+(?:-[A-Za-z0-9_-]+(?:=[^\s"']+|="[^"\r\n]*"|='[^'\r\n]*'|[ \t]+(?:[^\s"'-][^\s"']*|"[^"\r\n]*"|'[^'\r\n]*'))?))*[ \t]+)(?:("(?!\[REDACTED_)[A-Za-z0-9+/=]{16,}")|('(?!\[REDACTED_)[A-Za-z0-9+/=]{16,}')|(?!\[REDACTED_|["'])[A-Za-z0-9+/=]{16,})/g,
    replace: (_, prefix, dq, sq) => {
      if (dq) return `${prefix}"${UNSEAL_KEY}"`
      if (sq) return `${prefix}'${UNSEAL_KEY}'`
      return `${prefix}${UNSEAL_KEY}`
    },
  },
  {
    key: 'private_key',
    label: 'private key',
    // Match full PEM block up to END marker, or truncated PEM header + following base64/PEM header lines only
    // so a diagnostic message quoting "-----BEGIN PRIVATE KEY-----" never erases subsequent log lines.
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|(?:\r?\n[ \t]*(?:(?:\x1b\[[0-9;]*m)*[A-Za-z0-9+/=]{16,}(?:\x1b\[[0-9;]*m)*[ \t]*(?=\r?$)|(?:Proc-Type|DEK-Info):[^\r\n]*))*)/gm,
    replace: () => '[REDACTED_PRIVATE_KEY]',
  },
  {
    key: 'jwt',
    label: 'JWT',
    re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*\b/g,
    replace: () => '[REDACTED_JWT]',
  },
  {
    key: 'vault_token',
    label: 'Vault token',
    re: /\b(?:hv[sbr]\.[A-Za-z0-9._-]{12,}|[sbr]\.[A-Za-z0-9]{20,})\b/g,
    replace: () => '[REDACTED_VAULT_TOKEN]',
  },
  {
    // JSON header arrays: `"X-Consul-Token": ["tok1", "tok2"]` (handles earlier [REDACTED_*] markers & truncation)
    key: 'auth_header',
    label: 'auth header',
    re: new RegExp(String.raw`(["']?X-(?:Vault|Consul|Nomad)-Token["']?[ \t]*:[ \t]*\[)(${JSON_STRING_ARRAY_BODY})(\]?)`, 'gi'),
    replace: (_, open, body, close) => redactJsonStringArray(open, body, close, '[REDACTED_VAULT_TOKEN]'),
    count: (_, open, body) => countUnredactedJsonStrings(body),
  },
  {
    // Go-style unquoted bracketed header dumps: `X-Consul-Token:[tok1 tok2]`
    key: 'auth_header',
    label: 'auth header',
    re: /(["']?X-(?:Vault|Consul|Nomad)-Token["']?[ \t]*:[ \t]*\[)([ \t]*(?!\[REDACTED_|["'\]]\s*$)[^\s"',}\]\r\n]+(?:[ \t]+[^\s"',}\]\r\n]+)*[ \t]*)(\]|$)/gi,
    replace: (_, open, body, close) => `${open}${body.replace(/[^\s]+/g, '[REDACTED_VAULT_TOKEN]')}${close}`,
    count: (_, open, body) => (body.match(/[^\s]+/g) || []).length,
  },
  {
    key: 'auth_header',
    label: 'auth header',
    re: /(["']?X-(?:Vault|Consul|Nomad)-Token["']?[ \t]*:[ \t]*)(?:("(?!\[REDACTED_)(?:\\.|[^"\\\r\n])+")|('(?!\[REDACTED_)(?:\\.|[^'\\\r\n])+')|(?!\[REDACTED_|["'\[\]])([^\s"',}\[\]]+))/gi,
    replace: (_, prefix, dq, sq) => {
      if (dq) return `${prefix}"[REDACTED_VAULT_TOKEN]"`
      if (sq) return `${prefix}'[REDACTED_VAULT_TOKEN]'`
      return `${prefix}[REDACTED_VAULT_TOKEN]`
    },
  },
  {
    key: 'auth_header',
    label: 'auth header',
    re: /(["']?Authorization["']?[ \t]*:[ \t]*["']?(?:Bearer|Basic)[ \t]+)(?!\[REDACTED_)([^\s"',}\]]+)/gi,
    replace: (_, prefix) => `${prefix}[REDACTED_AUTH]`,
  },
  {
    key: 'aws_key',
    label: 'AWS key',
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replace: () => '[REDACTED_AWS_KEY]',
  },
  {
    key: 'aws_arn',
    label: 'AWS ARN',
    re: /\barn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s"',)]+/gi,
    replace: () => '[REDACTED_ARN]',
  },
  {
    key: 'secret_kv',
    label: 'secret field',
    re: new RegExp(String.raw`(["']?\b(?:${SECRET_KEYS.join('|')})\b["']?[ \t]*[:=][ \t]*)${SECRET_VALUE}`, 'gim'),
    replace: replaceSecretValue,
  },
  {
    // A bare `token` field is only a secret as an assignment (HCL/logfmt `token = ...`) or a JSON key
    // (`"token": ...`), so prose such as "failed to lookup token: invalid accessor" stays readable.
    key: 'secret_kv',
    label: 'secret field',
    re: new RegExp(String.raw`((?:["']token["'][ \t]*:|\btoken[ \t]*=)[ \t]*)${SECRET_VALUE}`, 'gim'),
    replace: replaceSecretValue,
  },
  {
    key: 'email',
    label: 'email',
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replace: () => '[REDACTED_EMAIL]',
  },
  {
    key: 'ip',
    label: 'IP address',
    // Match IPv6 literals (full, compressed with ::, or IPv4-mapped) without matching HH:MM:SS timestamps
    re: /(?<![A-Fa-f0-9:])(?:(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[Ff]{4}:)?(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|::(?:[Ff]{4}:)?(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7})(?![A-Fa-f0-9:])/g,
    replace: () => '[REDACTED_IP]',
  },
  {
    key: 'ip',
    label: 'IP address',
    // Match IPv4 only when all four octets are 0-255 and not part of a longer dotted OID
    re: /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d|\.\d)/g,
    replace: () => '[REDACTED_IP]',
  },
]

const LABELS = Object.fromEntries(RULES.map((r) => [r.key, r.label]))

export function redactText(input) {
  let out = String(input ?? '')
  const counts = {}

  for (const rule of RULES) {
    out = out.replace(rule.re, (...args) => {
      const n = rule.count ? rule.count(...args) : 1
      if (n > 0) counts[rule.key] = (counts[rule.key] || 0) + n
      return rule.replace(...args)
    })
  }

  const total = Object.values(counts).reduce((sum, n) => sum + n, 0)
  return { text: out, counts, total }
}

export function formatRedactionSummary(counts) {
  const parts = Object.entries(counts)
    .filter(([, n]) => n > 0)
    .map(([k, n]) => {
      const label = LABELS[k] || k
      return `${n} ${label}${n === 1 ? '' : label.endsWith('s') ? 'es' : 's'}`
    })
  return parts.join(', ')
}
