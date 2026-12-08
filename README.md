# River CLI (`river`)

Agent-first Rust CLI for the [River Console](https://console.river.ai) control
plane: manage teams, API keys, billing, usage, dedicated deployments,
checkpoints, training runs, projects, and River Metrics v2 from a terminal or
agent.

## Install

### macOS (and Linuxbrew)

```sh
brew install riverai-org/tap/river
```

### Linux (and macOS fallback)

```sh
curl -fsSL https://raw.githubusercontent.com/riverai-org/river-cli/main/install.sh | sh
```

Installs `river` to `~/.local/bin` (override with `RIVER_INSTALL_DIR`) after
verifying its SHA-256 checksum against the release's `SHA256SUMS`. Pin a
specific version with `RIVER_VERSION=v0.1.1`.

### Verify downloads

Every GitHub Release ships `SHA256SUMS` and GitHub SLSA build provenance
attestations:

```sh
shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify <downloaded-tarball> --repo riverai-org/river-cli
```

### Build from source

Requires the Rust toolchain pinned in `rust-toolchain.toml`:

```sh
cargo install --path . --locked
```

## Quickstart

Sign in with a short-lived, revocable `rvcli_` CLI session (browser PKCE or
device code over SSH):

```sh
river auth login
river auth login --device           # SSH / headless hosts
river whoami --json
river keys list --status active --fields id,key_prefix,name,is_active
river billing balance
river usage summary --days 30 --json
```

Without a CLI session, reporting reads also work with a River API key in
`RIVER_API_KEY` (never stored on disk; see
[console.river.ai/llms.txt](https://console.river.ai/llms.txt) for key-readable
endpoints):

```sh
RIVER_API_KEY=rv_... river usage by-model --days 30 --jsonl
```

## Agent-First Output and Exit Codes

- `--json`: pretty JSON on stdout (and structured JSON error envelope on stderr).
- `--jsonl`: one compact JSON object per item for list commands (pagination
  cursors emit on stderr unless `--quiet`).
- `--fields a,b,c`: project top-level or list-item fields (supports dot paths
  such as `cli_session.role`).
- `--no-input` / `RIVER_NO_INPUT=1`: disable interactive prompts (auto-enabled
  when stdin is not a TTY). Destructive mutations require `--yes`.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Server, network, or I/O error (`5xx`, transport failure) |
| `2` | Usage error, invalid input, missing `--yes`, or HTTP `400`/`422` |
| `3` | Authentication, role, or scope failure (`401`/`403`) |
| `4` | Not found, conflict, or gone (`404`/`409`/`410`) |
| `5` | Rate limited (`429`) |
| `6` | Service unavailable or pending (`503`/`425`) |

## Commands

Run `river --help` or `river <command> --help` for full flags and examples:

- `river auth` — `login`, `logout`, `status`, `token`, `sessions`
- `river whoami` — active user, role, pinned team, and session expiry
- `river context` — `show`, `list`, `set-profile`
- `river keys` — `list`, `get`, `revoke`, `delete` (create keys in Console)
- `river billing` — `balance`, `account`, `ledger`, `activity`, `activity-entries`, `activity-documents`, `auto-topup get`, `topup`, `pricing`, `alerts`, `full-weight`
- `river usage` — `summary`, `aggregate`, `by-model`, `by-key`, `timeseries`, `live`, `errors`, `latency`, `exports`
- `river audit` — `list`, `export` (Team Owner)
- `river models` — `list`
- `river deployments` — `list`, `create`, `scale`, `delete`
- `river checkpoints` — `list`, `get`, `download`, `delete`
- `river runs` — `list`, `get`, `requests`, `compute`, `metrics`, `sessions`
- `river requests` — `get` (`--input` / `--output`)
- `river projects` — `list`, `get`, `runs`, `update`, `metric-catalog`, `metric-series`
- `river metrics` — `runs`, `projects`, `summary`, `series`, `query`, `boards`
- `river teams` — `get`, `members list`, `invites list`
- `river api` — authenticated escape hatch for relative `/api/...` routes
- `river completions` — generate `bash`, `zsh`, `fish`, or `powershell` completions

## Shell Completions

Homebrew installs `bash`, `zsh`, and `fish` completions automatically. For
manual installs:

```sh
river completions zsh > ~/.zfunc/_river
river completions bash > ~/.local/share/bash-completion/completions/river
river completions fish > ~/.config/fish/completions/river.fish
```

## Security and License

- Security vulnerabilities: see [SECURITY.md](SECURITY.md).
- License: [Apache-2.0](LICENSE).
