# Shepherd

Unified router control plane (DHCPv4/v6, IPv6 RA, DNS/DoH/DoT + adblocking, monitoring, L2/L3 topology, alerts, declarative state, and agent proposal reconciliation) targeting Alpine Linux / OpenRC.

## Layout

- `cmd/shepherd/main.go` — thin entry point; wires `pkg/transport/cli` to `pkg/control/daemon`.
- `cmd/shepherd-import/` — standalone one-time migration CLI for Kea/AdGuardHome/radvd configs.
- `pkg/model/` — pure domain types, constants, and invariants (zero internal imports).
- `pkg/support/` — cross-cutting runtime primitives (`bus`, `lifecycle` FD handoff).
- `pkg/storage/store/` — SQLite `ConfigStore` & `TelemetryStore` using embedded `goose/v3` SQL migrations and `bqb` dynamic queries.
- `pkg/storage/tsdb/` — pure-Go embedded columnar delta-of-delta + `zstd` TSDB (`10s`/`1m`/`1h` tiers) with crash-safe WAL, O(1) file-based retention, and hard `MaxBytes` cap.
- `pkg/storage/eventlog/` — pure-Go Hive-partitioned `zstd`-Parquet event log storage (`dns`, `flows`, `alerts`) with crash-safe WAL, O(1) day-partition retention, and hard `MaxBytes` cap.
- `pkg/storage/analytics/` — embedded read-only DuckDB SQL query engine over `eventlog` Parquet views (`dns_logs`, `flow_logs`, `alert_logs`) and optional read-only SQLite `config.db` attach (CGO; compiles cleanly with `!cgo` stub).
- `pkg/dataplane/` — packet-level router servers and eBPF TCX/`kfree_skb` collector (`dhcp4`, `dhcp6`, `ra`, `dns`, `discovery`, `ebpf`).
- `pkg/control/` — business engines (`registry`, `reconcile`, `monitor`, `metrics`, `topology`, `alerts`, `auth`) and Uber `fx` service composition (`daemon`).
- `pkg/transport/` — external interfaces: `api` (`huma/v2` OpenAPI 3.1 + WS + SPA) and `cli` (`alecthomas/kong`, never imports `pkg/control/daemon`).
- `pkg/tooling/archcheck/` — import-boundary enforcement test run as part of `go test ./...`.
- `web/` — UniFi-inspired React 19 / TypeScript UI (Yarn 4, Vite 8, Tailwind v4, Wouter + Jotai, TanStack Query & Table v9, `@mantine/hooks`, uPlot, PixiJS v8, `oxfmt`, `oxlint`, `tsrs`) consuming generated OpenAPI types (`web/src/schema.d.ts`).

## Build and Verification

- OpenAPI + TypeScript schema codegen: `make openapi` (`shepherd openapi` -> `openapi.json` -> `web/src/schema.d.ts`).
- Go tests & import boundaries: `go vet ./... && go test -race -count=1 ./...`
- Frontend check & build: `(cd web && corepack yarn check && corepack yarn build)`
- Static Alpine binaries: `make build-alpine build-import-alpine`

## Conventions

- Keep `cmd/shepherd/main.go` thin; CLI subcommands live in `pkg/transport/cli` and daemon wiring lives in `pkg/control/daemon` (`go.uber.org/fx` modules).
- Never use `slog.Default()`; inject `*slog.Logger` (fallback to `slog.New(slog.DiscardHandler)` in constructors).
- SQL migrations live as numbered Goose SQL files under `pkg/storage/store/migrations/{config,telemetry}/`. Build dynamic queries with `bqb`.
- OpenAPI 3.1 generated from `pkg/transport/api` (`huma/v2`) is the single API contract; never hand-mirror API types in `web/src/`.
- Never modify or restart live services on `jelly` from local dev workflows.
