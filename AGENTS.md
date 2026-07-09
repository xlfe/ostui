# Repository Guidelines

## Project Structure & Module Organization

`main.go` is the CLI entry point for `ostui`, a Go TUI replacement for the OpenSnitch UI. Core packages live under `internal/`: `config` handles flags/defaults, `db` stores SQLite data, `server` implements the OpenSnitch gRPC UI service, `bus` coordinates events, and `tui` contains Bubble Tea views, components, prompts, and rule editing. Protobuf definitions are in `proto/ui.proto`; generated Go files are committed in `proto/protocol/`. Root-level `screen_*.png` files are README screenshots, and `rules.nix` / `opensnitch-rules.nix` are NixOS rule examples or exports.

## Build, Test, and Development Commands

- `make build`: compile the app to `./ostui`.
- `make run`: build and launch the TUI locally.
- `make proto`: regenerate `proto/protocol/*.pb.go` after editing `proto/ui.proto`.
- `make clean`: remove the local `ostui` binary.
- `go test ./...`: run all unit tests.
- `go test ./internal/tui -run TestName`: run a focused package test while iterating.

## Coding Style & Naming Conventions

Use standard Go formatting: run `gofmt` on changed `.go` files before committing. Keep package names short and lowercase, matching the existing `internal/<domain>` layout. Use exported identifiers only for cross-package APIs; keep helpers unexported when they are package-local. Prefer table-driven tests for parser, config, database, and UI state behavior. Do not hand-edit generated protobuf files; update `proto/ui.proto` and run `make proto`.

## Testing Guidelines

Tests use Go's standard `testing` package and are colocated with implementation files as `*_test.go`. Name tests by behavior, for example `TestPromptTimeoutAppliesDefaultAction` or `TestQueriesLoadDaemonRules`. Add focused tests for rule persistence, Nix export formatting, prompt behavior, and event routing when touching those areas. Run `go test ./...` before submitting changes.

## Commit & Pull Request Guidelines

Recent commits use concise, imperative subjects such as `Fix prompt space key...`, `Add README...`, and `Remove .envrc...`. Follow that style: start with `Add`, `Fix`, `Update`, `Remove`, or `Replace`, and keep the subject specific to the user-visible or behavioral change. Pull requests should include a short problem statement, the implementation summary, test results, and screenshots or terminal captures for visible TUI changes. Link related issues when available and call out any daemon, socket, database, or NixOS configuration implications.

## Security & Configuration Tips

Avoid committing local runtime files such as databases, logs, sockets, or exported personal firewall rules. Defaults write under `~/.config/ostui/`; use temporary paths when testing changes that create or mutate persistent data.
