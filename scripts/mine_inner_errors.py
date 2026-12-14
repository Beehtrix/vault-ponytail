#!/usr/bin/env python3
"""
Mine high-signal inner wrapped errors (fmt.Errorf, errors.New, logical.ErrorResponse,
errwrap.Wrapf) from local HashiCorp Vault OSS + go-kms-wrapping + raft source trees
into src/data/vault-inner-errors.json.

Only public error message templates are emitted (no source code or comments).
"""

import json
import os
import re
from collections import Counter

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_INDEX_PATH = os.path.join(REPO_ROOT, "src", "data", "vault-log-index.json")
OUT_PATH = os.path.join(REPO_ROOT, "src", "data", "vault-inner-errors.json")

SOURCES = [
    ("/home/ubuntu/vault-src", ["vault", "physical", "builtin", "audit", "http", "shamir", "plugins", "serviceregistration"]),
    ("/tmp/vault-115", ["builtin/audit"]),
    ("/home/ubuntu/kms-src", ["."]),
    ("/home/ubuntu/raft-src", ["."]),
]

CONST_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"\n\\]{2,40})"')
CALL_RE = re.compile(
    r'\b(?:fmt\.Errorf|errors\.New|logical\.ErrorResponse|errwrap\.Wrapf)\(\s*"([^"\n\\]*(?:\\.[^"\n\\]*)*)"((?:\s*,\s*[A-Za-z_][A-Za-z0-9_.]*)*)'
)
FMT_VERB_RE = re.compile(r'%[+\-#0 ]*\d*(?:\.\d+)?[vTtbcdoqxXUeEfFgGspw]')

# Skip developer-only assertions and overly generic wrappers
NOISE_RES = [
    re.compile(r'\b(?:nil pointer|must not be nil|cannot be nil|is nil|was nil|should not happen|unreachable|not implemented|TODO|FIXME|unexpected type|invalid type|expected type|missing context|context is nil)\b', re.I),
    re.compile(r'^(?:error|failed|unable|could not)\s+(?:to\s+)?(?:read|write|parse|get|set|list|delete|create|update|marshal|unmarshal|encode|decode|load|save|close|open|fetch|check|validate|convert|build|copy|remove|put|run|start|stop|init|initialize)\w*(?:\s+(?:the|a|an|from|to|for|in|of))?\s*$', re.I),
    re.compile(r'^(?:invalid|missing|empty|unknown|unsupported|bad)\s+(?:input|value|type|argument|parameter|config|configuration|request|response|data|field|key|name|path|id|format|option)\s*$', re.I),
    re.compile(r'^failed to (?:read|write|get|put|delete|list|marshal|unmarshal|decode|encode|parse)\b.{0,12}$', re.I),
    re.compile(r'^\s*%[svqwd]\b'),
]

EXTERNAL_HINTS = re.compile(
    r'\b(?:is required|must be|cannot be empty|not allowed|permission denied|unauthorized|forbidden|'
    r'invalid|malformed|expired|revoked|missing|unsupported|not found|already exists|already in use|'
    r'does not exist|does not match|too (?:large|small|long|short|many)|exceeds|quota|rate limit|'
    r'locked out|connection|timeout|timed out|certificate|tls|x509|kms|hsm|pkcs11|ldap|oidc|jwt|aws|gcp|azure|kubernetes)\b',
    re.I,
)
INTERNAL_HINTS = re.compile(
    r'\b(?:barrier|storage|raft|snapshot|wal|merkle|replication|seal|unseal|shamir|core|keyring|'
    r'mount table|lease|expiration|rollback|marshal|unmarshal|protobuf|corrupt|inconsistent|deadlock)\b',
    re.I,
)


def classify_subsystem(root_dir, rel_path, msg):
    p = rel_path.lower().replace("\\", "/")
    m = msg.lower()

    if "kms-src" in root_dir:
        return "seal"
    if "raft-src" in root_dir:
        return "raft"

    if p.startswith("audit/") or "/audit/" in p or "audit" in os.path.basename(p):
        return "audit"
    if "physical/raft" in p or "raft" in os.path.basename(p) or "autopilot" in p:
        return "raft"
    if p.startswith("physical/") or "storage" in os.path.basename(p):
        return "storage"
    if "builtin/logical/pki" in p or "/pki/" in p:
        return "pki"
    if "builtin/logical/transit" in p or "/transit/" in p:
        return "transit"
    if "builtin/credential/" in p or "/auth/" in p or "mfa" in p or "login" in os.path.basename(p):
        return "auth"
    if "shamir" in p or "seal" in os.path.basename(p) or "barrier" in os.path.basename(p) or "unseal" in m:
        return "seal"
    if "identity" in p or "entity" in os.path.basename(p) or "alias" in os.path.basename(p):
        return "identity"
    if "token" in os.path.basename(p) or "expiration" in os.path.basename(p) or "lease" in os.path.basename(p):
        return "token"
    if "replication" in p:
        return "replication"
    if "plugins/" in p or "plugin" in os.path.basename(p):
        return "plugin"
    if "tls" in os.path.basename(p) or "x509" in m or "certificate" in m:
        return "tls"
    if "cluster" in os.path.basename(p) or "forward" in os.path.basename(p) or "ha" in os.path.basename(p) or "leader" in m:
        return "ha"
    if "namespace" in m or "license" in m or "sentinel" in m or "control group" in m:
        return "enterprise"
    if "policy" in os.path.basename(p) or "acl" in os.path.basename(p):
        return "auth"
    return "core"


def classify_location(msg, subsystem):
    ext = bool(EXTERNAL_HINTS.search(msg))
    intl = bool(INTERNAL_HINTS.search(msg))
    if ext and intl:
        return "both"
    if ext:
        return "external"
    if subsystem in ("storage", "seal", "tls"):
        return "both"
    return "internal"


def clean_message(raw, args_str, consts):
    try:
        msg = bytes(raw, "utf-8").decode("unicode_escape")
    except Exception:
        msg = raw
    msg = re.sub(r'\s+', ' ', msg).strip()

    # Resolve simple file-local string constants passed to %s / %q
    if args_str and ('%s' in msg or '%q' in msg):
        args = [a.strip() for a in args_str.split(',') if a.strip()]
        idx = 0

        def repl(match):
            nonlocal idx
            verb = match.group(0)
            if idx < len(args):
                arg = args[idx]
                idx += 1
                if arg in consts and verb in ('%s', '%q'):
                    return consts[arg]
            return verb

        msg = FMT_VERB_RE.sub(repl, msg)

    # Strip trailing/leading wrapping format verbs (": %w", ": %v", ": %s", etc.)
    msg = re.sub(r'(?:[:;\-,\s]+%[#+\-0 ]*[wvsq])+$', '', msg).strip()
    msg = re.sub(r'^(?:%[#+\-0 ]*[wvsq][:\s]+)+', '', msg).strip()
    msg = msg.rstrip(':').strip()
    return msg


def longest_static_chunk(msg):
    chunks = [c.strip() for c in FMT_VERB_RE.split(msg)]
    return max((len(c) for c in chunks), default=0)


def main():
    with open(LOG_INDEX_PATH, encoding="utf-8") as f:
        existing_logs = {e["m"].lower() for e in json.load(f)["entries"]}

    found = {}
    for root_dir, subdirs in SOURCES:
        if not os.path.isdir(root_dir):
            continue
        for sd in subdirs:
            base = os.path.join(root_dir, sd) if sd != "." else root_dir
            if not os.path.isdir(base):
                continue
            for dp, dns, fns in os.walk(base):
                dns[:] = [
                    x for x in dns
                    if x not in ("vendor", "testdata", "mocks", "mock", ".git", "ui", "website", "enos", "tools")
                ]
                for fn in fns:
                    if not fn.endswith(".go") or fn.endswith("_test.go"):
                        continue
                    path = os.path.join(dp, fn)
                    rel = os.path.relpath(path, root_dir)
                    try:
                        text = open(path, encoding="utf-8", errors="ignore").read()
                    except Exception:
                        continue
                    consts = dict(CONST_RE.findall(text))
                    for m in CALL_RE.finditer(text):
                        cleaned = clean_message(m.group(1), m.group(2), consts)
                        if not cleaned:
                            continue
                        low = cleaned.lower()
                        if low in existing_logs:
                            continue
                        if len(cleaned) < 14 or len(cleaned) > 150:
                            continue
                        verbs = FMT_VERB_RE.findall(cleaned)
                        if len(verbs) > 3:
                            continue
                        static = FMT_VERB_RE.sub(' ', cleaned)
                        alnum_len = len(re.sub(r'[^a-z0-9]', '', static, flags=re.I))
                        words = re.findall(r'[a-z0-9_]{2,}', static.lower())
                        has_ident = '_' in static
                        if alnum_len < (14 if has_ident else 18):
                            continue
                        if len(words) < 3:
                            continue
                        if longest_static_chunk(cleaned) < 10:
                            continue
                        if any(nr.search(static.strip()) for nr in NOISE_RES):
                            continue
                        # Skip messages with weird template/SQL/JSON fragments
                        if any(ch in cleaned for ch in ('\t', '\r', '\\n', '{{', '}}', 'SELECT ', 'INSERT ', 'UPDATE ', 'DELETE FROM')):
                            continue

                        sub = classify_subsystem(root_dir, rel, cleaned)
                        loc = classify_location(cleaned, sub)
                        if low not in found:
                            found[low] = {
                                "m": cleaned,
                                "s": sub,
                                "l": loc,
                                "lv": "error",
                                "k": "err",
                            }

    entries = sorted(found.values(), key=lambda e: (e["s"], e["m"].lower()))
    out = {"version": 1, "count": len(entries), "entries": entries}
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(out, f, separators=(",", ":"))
        f.write("\n")

    size_kb = os.path.getsize(OUT_PATH) / 1024
    print(f"Wrote {len(entries)} inner error templates to {OUT_PATH} ({size_kb:.1f} KB)")
    print("By subsystem:", Counter(e["s"] for e in entries).most_common())
    print("Check 'file_path is required':", "file_path is required" in found)


if __name__ == "__main__":
    main()
