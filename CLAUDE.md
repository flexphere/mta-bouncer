# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```sh
# build
go build ./cmd/mta-bouncer

# full test suite (matches CI)
go test ./... -race -count=1 -timeout 120s

# single test / single subtest
go test ./rules -run TestParseJSON_HappyPath
go test ./smtpd -run TestSMTP_RCPTPhaseRulesProduceExpectedCodes/notfound

# lint (CI also runs golangci-lint v latest)
go vet ./...
golangci-lint run --timeout=5m

# run locally with the shipped example rules + a self-signed cert
go run ./cmd/mta-bouncer \
  --rules-file=testdata/rules.example.json \
  --listen=:2525,starttls \
  --tls-self-signed

# end-to-end smoke (needs swaks + openssl on PATH)
./scripts/smoke.sh
```

## Architecture

The binary is a receiving-side SMTP mock. The big picture:

```
CLI flags ─▶ config ─▶ rules.LoadFromJSON ─▶ smtpd.Backend ─▶ N listeners
                            (RuleSet)                          (plain / starttls / tls)
```

**`rules` (public package).** JSON-driven rule engine. The core is intentionally
ignorant of any specific bounce-classification system: rules come from the
user-supplied `--rules-file=path.json` and are matched on the recipient's local
part. A `fallback` rule is required and handles non-matching recipients. The
parser sets `DisallowUnknownFields()` so typos in the JSON fail loudly. `rules`
and `smtpd` are public (not under `internal/`) because external tooling that
generates rule files commonly wants to embed the same backend in its own
integration tests.

**`smtpd` (public package).** Wraps `emersion/go-smtp` with a `Backend` that
applies rules per recipient. Two distinct phases matter:

- `phase: "rcpt"` — response emitted during `RCPT TO`. The default.
- `phase: "data"` — `RCPT TO` is accepted; the rule fires after the message
  body's `<CRLF>.<CRLF>`. Used to simulate post-DATA failures like oversize.
  Per-recipient deferred rules are queued on the session and applied in
  `session.Data`. Validation rejects `phase: "data"` paired with a 2xx code
  (meaningless).

`smtpd.New(*rules.RuleSet, *slog.Logger) *Backend` is the lightweight entry
point that consumers embed in tests. `smtpd.Server` is the multi-listener
orchestrator used by `cmd/mta-bouncer`.

**`config`.** Parses `--listen=addr,mode[,proxy]` (repeatable; modes are
`plain` / `starttls` / `tls`). Every flag is also reachable via
`MTA_BOUNCER_<SCREAMING_SNAKE>` env vars. `MTA_BOUNCER_LISTEN` is the one
exception that uses `;` to separate specs because each spec contains `,`.

**`tlsutil`.** Two cert sources:

1. **File-backed** via `--tls-cert` / `--tls-key`. Hot-reloaded by watching the
   *parent directories* (not the files themselves) — this is required because
   cert-manager / Kubernetes Secret mounts replace files via atomic symlink
   swap, which file-level watches miss. Strategy is selectable:
   `--tls-reload=fsnotify|sighup|off`.
2. **Self-signed** via `--tls-self-signed` (dev fallback). The generated cert
   is cached at `--tls-self-signed-cache` so restarts reuse the same one, and
   its SHA256 fingerprint is logged at startup for clients to pin or trust.

Both paths funnel through `tls.Config.GetCertificate`, so reloads are zero-
downtime and SNI can be added without changing call sites.

**`proxyproto`.** Listener wrapper for L4 proxies (Cloudflare Spectrum, GCP/AWS
NLB). Enabled per-listener via `--listen=...,proxy`. Trusted peers are
CIDR-allowlisted with `--proxy-trust`; that listener uses `pp.REQUIRE` (no
header → reject) for proxy-protocol listeners and `pp.USE` for the
trust-listed listeners without `,proxy`.

**Logger + `/healthz`.** Inlined into `cmd/mta-bouncer/main.go` (`newLogger`
and `healthServer`). No separate package — too thin to justify one.

## Constraints worth knowing before editing

- **Don't reintroduce hardcoded rules.** The package was deliberately
  refactored to load rules exclusively from JSON. There is no built-in default
  set — `--rules-file` is required at startup.
- **The `{addr}` placeholder** in a rule's `response.message` is substituted
  with `<rcpt@host>` at render time. Case-insensitive local-part matching
  strips any `+tag` suffix.
- **go-smtp wire-format quirk.** Multi-line responses (Message containing
  `\n`) emit continuation lines as `code-text` *without* the enhanced code,
  and only the final line carries it (`code ec.x.x text`). Anything that
  reconstructs the wire form (e.g. for hashing or upstream classification)
  must mirror this.
- **`session.Data` always drains the body** before deciding the response,
  even when rejecting. go-smtp requires it.
- **golangci-lint excludes G402** (TLS MinVersion) because the user controls
  it via `--tls-min-version`; don't add a hardcoded MinVersion to "fix" it.
- **Smoke script awk pattern** keys on swaks output (`<-` / `<~` / `<~*`
  prefixes) and filters out the QUIT `221` reply. Touching swaks invocation
  flags can break code extraction silently — verify with `expect=X got=X`
  output after changes.

## Adding a new rule type or match dimension

Today `Match` only supports `local_part`. The struct is shaped to grow
(`rules/rules.go::Match`) — add a field, update `convertRule` in `load.go`,
extend `Lookup` to consult the new dimension. Keep `DisallowUnknownFields`
working by adding the field name to the `jsonRule` struct tag, not by
relaxing the decoder.
