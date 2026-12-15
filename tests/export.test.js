import { describe, expect, it } from 'vitest'
import { analyze } from '../src/matcher.js'
import { formatRedactionSummary, redactText } from '../src/redact.js'
import { buildTicketMarkdown } from '../src/exportMarkdown.js'

describe('redactText', () => {
  it('scrubs Vault tokens, JWTs, AWS keys/ARNs, secrets, emails, and IPv4s without mangling versions', () => {
    const sample = [
      'Vault v1.19.2 X-Vault-Token: hvs.CAESIJ1234567890abcdef',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig123',
      'key=AKIAIOSFODNN7EXAMPLE arn=arn:aws:kms:us-east-1:123456789012:key/abcd-1234',
      'secret_id="my-super-secret" user=alice@example.com peer=10.24.0.15:8201',
    ].join('\n')

    const res = redactText(sample)
    expect(res.text).toContain('Vault v1.19.2')
    expect(res.text).not.toContain('hvs.CAESIJ1234567890abcdef')
    expect(res.text).not.toContain('eyJhbGciOiJIUzI1NiJ9')
    expect(res.text).not.toContain('AKIAIOSFODNN7EXAMPLE')
    expect(res.text).not.toContain('123456789012')
    expect(res.text).not.toContain('my-super-secret')
    expect(res.text).not.toContain('alice@example.com')
    expect(res.text).not.toContain('10.24.0.15')
    expect(res.text).toContain('[REDACTED_VAULT_TOKEN]')
    expect(res.text).toContain('[REDACTED_JWT]')
    expect(res.text).toContain('[REDACTED_AWS_KEY]')
    expect(res.text).toContain('[REDACTED_ARN]')
    expect(res.text).toContain('[REDACTED_SECRET]')
    expect(res.text).toContain('[REDACTED_EMAIL]')
    expect(res.text).toContain('[REDACTED_IP]:8201')
    expect(res.total).toBeGreaterThanOrEqual(7)
    expect(formatRedactionSummary(res.counts)).toContain('Vault token')
  })

  it('scrubs JSON password fields and quoted secrets containing spaces without crossing lines', () => {
    const sample = [
      '{"password": "my secret pass with spaces"}',
      'password="two words"',
      'password=',
      '2024-05-01T10:00:00Z [ERROR] core: next line intact',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).toContain('{"password": "[REDACTED_SECRET]"}')
    expect(res.text).toContain('password="[REDACTED_SECRET]"')
    expect(res.text).toContain('password=\n2024-05-01T10:00:00Z [ERROR] core: next line intact')
    expect(res.text).not.toContain('my secret pass')
    expect(res.text).not.toContain('two words')
  })

  it('scrubs JSON Authorization and X-Vault-Token headers without crossing lines when empty', () => {
    const sample = [
      '{"Authorization": "Basic dXNlcjpwYXNz", "X-Vault-Token": "custom-tok-123"}',
      'X-Vault-Token: ',
      'Authorization: Bearer ',
      '2024-05-01T10:00:00Z [ERROR] core: intact line',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).toContain('{"Authorization": "Basic [REDACTED_AUTH]", "X-Vault-Token": "[REDACTED_VAULT_TOKEN]"}')
    expect(res.text).toContain('X-Vault-Token: \nAuthorization: Bearer \n2024-05-01T10:00:00Z [ERROR] core: intact line')
    expect(res.text).not.toContain('dXNlcjpwYXNz')
    expect(res.text).not.toContain('custom-tok-123')
  })

  it('scrubs sentence-ending IPv4 addresses while preserving longer dotted OIDs', () => {
    const res = redactText('Failed connecting to 10.0.0.5. OID 1.2.840.113549.1 stays intact.')
    expect(res.text).toBe('Failed connecting to [REDACTED_IP]. OID 1.2.840.113549.1 stays intact.')
    expect(res.counts.ip).toBe(1)
  })

  it('handles brackets, truncated quotes, and JSON null/bool/number secret fields safely', () => {
    const sample = [
      'password=abc]def123',
      'password="truncated-secret-without-closing-quote',
      '{"password": null, "api_key": 987654, "client_secret": false}',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).toContain('password=[REDACTED_SECRET]\n')
    expect(res.text).toContain('password="[REDACTED_SECRET]\n')
    expect(res.text).not.toContain('def123')
    expect(res.text).not.toContain('truncated-secret')
    expect(res.text).not.toContain('987654')
    const jsonLine = res.text.split('\n')[2]
    expect(JSON.parse(jsonLine)).toEqual({
      password: '[REDACTED_SECRET]',
      api_key: '[REDACTED_SECRET]',
      client_secret: '[REDACTED_SECRET]',
    })
    expect(redactText('password=True').text).toBe('password=[REDACTED_SECRET]')
  })

  it('scrubs PEM private keys across multiple lines', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----'
    const res = redactText(pem)
    expect(res.text).toBe('[REDACTED_PRIVATE_KEY]')
    expect(res.counts.private_key).toBe(1)
  })
})

describe('redactText: Vault key material and secret fields', () => {
  it('scrubs unseal and recovery keys from vault operator init output', () => {
    const sample = [
      'Unseal Key 1: 3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      'Unseal Key 2: Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6',
      'Recovery Key 1: cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFy',
      'Initial Root Token: hvs.CAESIJ1abcdefghijklmnopqrstuvwxyz',
      '',
      'Vault initialized with 5 key shares and a key threshold of 3.',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).not.toContain('3q2+7wAAAA')
    expect(res.text).not.toContain('Zm9vYmFyYmF6')
    expect(res.text).not.toContain('cXV4Zm9vYmFy')
    expect(res.text).toContain('Unseal Key 1: [REDACTED_UNSEAL_KEY]')
    expect(res.text).toContain('Recovery Key 1: [REDACTED_UNSEAL_KEY]')
    expect(res.text).toContain('Vault initialized with 5 key shares and a key threshold of 3.')
    expect(res.counts.unseal_key).toBe(3)
    expect(formatRedactionSummary(res.counts)).toContain('3 unseal keys')
  })

  it('scrubs unseal and recovery key arrays in JSON init output', () => {
    const sample = JSON.stringify({
      unseal_keys_b64: ['3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6'],
      unseal_keys_hex: ['deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef'],
      recovery_keys_b64: ['cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFy'],
      unseal_threshold: 3,
    }, null, 2)
    const res = redactText(sample)
    expect(res.text).not.toContain('3q2+7wAAAA')
    expect(res.text).not.toContain('deadbeef')
    expect(res.text).not.toContain('cXV4Zm9vYmFy')
    expect(res.text).toContain('"unseal_threshold": 3')
    expect(() => JSON.parse(res.text)).not.toThrow()
    expect(res.counts.unseal_key).toBe(4)
  })

  it('scrubs truncated JSON init key arrays when export cuts off before closing bracket', () => {
    const truncated = [
      '{',
      '  "unseal_keys_b64": [',
      '    "3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",',
      '    "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6',
    ].join('\n')
    const res = redactText(truncated)
    expect(res.text).not.toContain('3q2+7wAAAA')
    expect(res.text).not.toContain('Zm9vYmFyYmF6')
    expect(res.counts.unseal_key).toBe(2)
  })

  it('scrubs a key passed to vault operator unseal on the command line (bare, quoted, and with flag values)', () => {
    expect(
      redactText('$ vault operator unseal 3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA').text,
    ).toBe('$ vault operator unseal [REDACTED_UNSEAL_KEY]')
    expect(
      redactText('$ vault operator unseal "3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"').text,
    ).toBe('$ vault operator unseal "[REDACTED_UNSEAL_KEY]"')
    expect(
      redactText("$ vault operator unseal -address https://vault.example.com:8200 -tls-skip-verify '3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'").text,
    ).toBe("$ vault operator unseal -address https://vault.example.com:8200 -tls-skip-verify '[REDACTED_UNSEAL_KEY]'")
    expect(
      redactText('$ vault operator unseal -reset').text,
    ).toBe('$ vault operator unseal -reset')
  })

  it('scrubs truncated JSON init key arrays without erasing subsequent log lines', () => {
    const truncated = [
      '{',
      '  "unseal_keys_b64": [',
      '    "3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",',
      '{"@level":"error","@message":"failed to unseal","error":"seal is sealed"}',
    ].join('\n')
    const res = redactText(truncated)
    expect(res.text).not.toContain('3q2+7wAAAA')
    expect(res.text).toContain('"@message":"failed to unseal"')
    expect(res.text).toContain('"error":"seal is sealed"')
    expect(res.counts.unseal_key).toBe(1)
  })

  it('scrubs JSON and Go-style bracketed header arrays even after earlier token redaction', () => {
    const sample = [
      JSON.stringify({
        'X-Vault-Token': ['hvs.CAESIJ1234567890abcdef', '0b9d1c2e-5678-4abc-9def-0123456789ab'],
        'X-Consul-Token': ['0b9d1c2e-5678-4abc-9def-0123456789ab'],
        'X-Nomad-Token': ['9a8b7c6d-1234-4abc-9def-0123456789ab'],
      }),
      'map[X-Consul-Token:[0b9d1c2e-5678-4abc-9def-0123456789ab] X-Nomad-Token:[9a8b7c6d-1234-4abc-9def-0123456789ab]]',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).not.toContain('0b9d1c2e')
    expect(res.text).not.toContain('9a8b7c6d')
    const parsed = JSON.parse(res.text.split('\n')[0])
    expect(parsed['X-Vault-Token']).toEqual(['[REDACTED_VAULT_TOKEN]', '[REDACTED_VAULT_TOKEN]'])
    expect(parsed['X-Consul-Token']).toEqual(['[REDACTED_VAULT_TOKEN]'])
    expect(parsed['X-Nomad-Token']).toEqual(['[REDACTED_VAULT_TOKEN]'])
    expect(res.text.split('\n')[1]).toContain('X-Consul-Token:[[REDACTED_VAULT_TOKEN]]')
    expect(res.text.split('\n')[1]).toContain('X-Nomad-Token:[[REDACTED_VAULT_TOKEN]]')
  })

  it('scrubs AWS secret keys and unseal/recovery key fields', () => {
    const sample = [
      'secret_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      '"secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
      'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      'unseal_key=abcd1234abcd1234',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).not.toContain('wJalrXUtnFEMI')
    expect(res.text).not.toContain('abcd1234abcd1234')
    expect(res.text).toContain('"secret_key": "[REDACTED_SECRET]"')
  })

  it('scrubs token assignments and Consul token headers without mangling prose', () => {
    const sample = [
      'token = "8f2c1d6e-1234-4abc-9def-0123456789ab"',
      '{"token":"8f2c1d6e-1234-4abc-9def-0123456789ab","token_type":"service"}',
      'X-Consul-Token: 0b9d1c2e-5678-4abc-9def-0123456789ab',
      '[ERROR] core: failed to lookup token: invalid accessor',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).not.toContain('8f2c1d6e')
    expect(res.text).not.toContain('0b9d1c2e')
    expect(res.text).toContain('"token_type":"service"')
    expect(res.text).toContain('[ERROR] core: failed to lookup token: invalid accessor')
  })
})

describe('redactText: truncated JSON arrays', () => {
  it('redacts a key share cut off mid-string and leaves the text after the array alone', () => {
    const sample = [
      '{"unseal_keys_b64": ["3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "Zm9vYmFyYmF6cXV4Zm9v',
      '2024-05-01T10:00:00Z [INFO]  core: seal configuration type="awskms" path="sys/unseal" [x]',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).not.toContain('3q2+7wAAAA')
    expect(res.text).not.toContain('Zm9vYmFyYmF6')
    expect(res.text).toContain('type="awskms" path="sys/unseal" [x]')
    expect(res.counts.unseal_key).toBe(2)
  })

  it('redacts a token cut off mid-string in a header array and leaves later lines alone', () => {
    const sample = [
      '{"headers":{"x-consul-token":["0b9d1c2e-5678-4abc-9def',
      '2024-05-01T10:00:00Z [INFO]  core: request path="secret/data/app" [x]',
    ].join('\n')
    const res = redactText(sample)
    expect(res.text).not.toContain('0b9d1c2e')
    expect(res.text).toContain('path="secret/data/app" [x]')
    expect(res.counts.auth_header).toBe(1)
  })
})

describe('buildTicketMarkdown', () => {
  it('exports ranked matches with checked checklist items, KB links, and redacted input', () => {
    const raw = '2024-05-01T10:00:00Z [WARN] storage.raft: heartbeat timeout reached, starting election: last-leader-addr=10.0.0.2:8201 token=hvs.CAESIJ1234567890abcdef'
    const results = analyze(raw, { limit: 1 })
    const id = results[0].entry.id

    const { markdown, redaction } = buildTicketMarkdown({
      rawInput: raw,
      results,
      vaultVersion: '2.2',
      checkedById: { [id]: [true, false] },
      redact: true,
    })

    expect(redaction.total).toBe(2)
    expect(markdown).toContain('## Vault Ponytail Triage Report')
    expect(markdown).toContain('**Vault version:** 2.2.x')
    expect(markdown).toContain('- [x] ')
    expect(markdown).toContain('- [ ] ')
    expect(markdown).toContain('**Related KB & docs:**')
    expect(markdown).toContain('[REDACTED_IP]:8201')
    expect(markdown).toContain('[REDACTED_VAULT_TOKEN]')
    expect(markdown).not.toContain('10.0.0.2')
    expect(markdown).not.toContain('hvs.CAESIJ1234567890abcdef')
  })

  it('exports NoMatch fallback with inferred subsystem, HTTP status, and checked steps', () => {
    const raw = '2024-05-01T10:00:00Z [ERROR] storage.raft: custom unrecognized glitch Code: 503 peer=192.168.1.9'
    const { markdown } = buildTicketMarkdown({
      rawInput: raw,
      results: [],
      vaultVersion: '2.2',
      checkedById: { __nomatch__: [true] },
      redact: true,
    })

    expect(markdown).toContain('### No exact error pattern matched')
    expect(markdown).toContain('Inferred subsystem: raft')
    expect(markdown).toContain('HTTP 503')
    expect(markdown).toContain('- [x] ')
    expect(markdown).not.toContain('192.168.1.9')
  })

  it('uses a longer code fence when raw logs contain triple backticks', () => {
    const raw = '```nested\n[ERROR] something broke\n```'
    const { markdown } = buildTicketMarkdown({ rawInput: raw, results: [], redact: true })
    expect(markdown).toContain('````text')
  })
})
