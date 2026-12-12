# tester-harness

**An MCP security toolserver for accountable, autonomous security testing.**

tester-harness exposes security tooling over the [Model Context Protocol](https://modelcontextprotocol.io). It has **no embedded LLM and no agent loop** — you connect your own MCP client (Claude Code, Cursor, or any other harness) and it becomes the brain. The server runs each tool in an isolated, per-engagement sandbox behind scope, rule and approval gates, under an operator-signed Rules of Engagement, and records every action to a tamper-evident, independently verifiable audit chain.

It is a single pure-Go binary with no runtime Node or cloud dependencies, built to run self-hosted and air-gapped.

> **Status: `v0.7.5-beta.2` — pre-release.** Under active development; interfaces may change and it has not had its first public release. This build is cut from the completed v0.7.x line.

## Why

Autonomous agents can now drive real security tools. tester-harness makes that **accountable**: the agent proposes, a human operator authorizes and signs, and the complete record can be verified by someone who does not trust the harness. The same record makes the tooling net-defensive — every action an attacker-style agent takes is attributable and auditable.

## Highlights (current state)

- **Native HTTP/2 testing** — a frame-level h2/h2c engine covering recon, bounded arbitrary requests, resource-exhaustion resilience, and detection-only request-smuggling / desync — classes HTTP/1 tooling cannot reach. The dangerous classes are gated by a fail-closed, operator-signed opt-in on top of per-run approval.
- **gRPC testing** — service / method detection, gRPC-Web invocation, and bounded fuzzing.
- **HTTP capture as evidence** — records a target's HTTP/1 and HTTP/2 exchanges, under a signed RoE clause, with secrets masked.
- **Signed Rules of Engagement** — scope, tool rules, opsec posture, asset classes, exploit plan and dangerous-class opt-ins, frozen under a content hash and put in force by an operator signature.
- **Tamper-evident audit record** — a hash-chained activity log with instance-signed checkpoints, exportable as a bundle that `harness-verify` checks fully offline.
- **Find → fix loop** — triage, SSVC-style priority in the operator's own asset context, retests that re-run a finding's recorded proof, offline CVE / KEV / EPSS correlation, reports and ticketing.
- **Recon & purple-team** — scope-gated discovery and OSINT, ATT&CK coverage, and self-cleaning beacon / detection tests.
- **Operator console** — a bespoke, pure-Go, zero-Node single-page console for authorizing and reviewing the human-gated actions.

## Quick start

Requires [Go 1.27+](https://go.dev/dl/) for native builds, or Docker for the zero-config path.

**Docker (Postgres + harness + sandbox):**
```bash
make up        # build and start the stack
make doctor    # run preflight checks in the container
make down      # stop and remove the stack
```

**Native (your own Postgres):**
```bash
cp .env.example .env               # set DATABASE_DSN and secrets
cp config.example.yaml config.yaml
make build                         # harness, harness-stdio, harness-signoff
./harness --doctor                 # environment diagnostics
./harness --config config.yaml     # start the HTTP server (default :8081)
```

Point your MCP client at the server's `/mcp` endpoint with a client key. See `config.example.yaml` and `.env.example` for configuration.

## Repository layout

| Path | What |
|------|------|
| `cmd/` | Entry points: `harness` (HTTP), `harness-stdio`, `harness-signoff` (offline signing), `harness-verify` (offline audit check), and the sandbox probe tools. |
| `internal/` | Implementation: the MCP server, the execution gate, the sandbox, governance (RoE, sign-offs), the audit chain, findings, and the console. |
| `tools/` | YAML tool wrappers run in the sandbox. |
| `roles/` | Role configs (system prompt + allowed-tool ACLs). |
| `skills/`, `knowledge_base/` | Skill methodologies and reference knowledge. |

## Roadmap

- **v0.8.0** — purple-team & self-detectability: make agent attacks (including the harness's own traffic) detectable, with continuous defensive validation.
- **v0.9.0** — a deterministic, harness-agnostic self-improving research loop, with a reproducible benchmark.
- **v1.0.0** — first public release.

## License

MIT — see [LICENSE](LICENSE).
