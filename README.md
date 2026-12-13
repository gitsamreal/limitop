# limitop

A btop/htop-style terminal monitor for **Claude Code** and **Codex** usage limits.

- 5-hour session and weekly windows for both tools (plus Opus/Sonnet weekly when reported)
- Live countdowns to every reset, ticking every second
- Gradient usage bars with an even-pace marker `┃`
- Pace forecast: `▼ 13% under even pace · ~76% at reset` or `▲ on pace to hit limit in 1h38m`
- 24h sparkline of 5-hour usage (Codex history is backfilled from session logs)
- Single file, Python 3.9+ standard library only

## Install

```sh
git clone https://github.com/gitsamreal/limitop.git
ln -s "$PWD/limitop/limitop.py" ~/.local/bin/limitop
limitop
```

## Keys

| key | action |
| --- | --- |
| `q` | quit |
| `r` | refresh now |
| `s` | cycle layout (auto / side-by-side / stacked) |

## Where the data comes from

- **Claude** — `https://api.anthropic.com/api/oauth/usage` (the endpoint behind `/usage`), authenticated with your existing Claude Code login: the macOS Keychain item `Claude Code-credentials`, or `~/.claude/.credentials.json` on Linux. Polled every 120s.
- **Codex** — `https://chatgpt.com/backend-api/wham/usage` using `~/.codex/auth.json`, polled every 60s. Falls back to the `rate_limits` snapshots Codex writes into `~/.codex/sessions/**/rollout-*.jsonl`, so it also works offline.

Credentials are read at runtime and sent only to their own provider. Nothing is stored except usage percentages, kept in `~/.local/state/limitop/` for the history sparkline.

These are undocumented endpoints and may change without notice.

## Options

```
--claude-interval N   seconds between Claude polls (default 120)
--codex-interval N    seconds between Codex polls (default 60)
--no-claude / --no-codex
--codex-logs-only     read Codex limits from session logs only
--offline             no network; Codex logs + cached data
--once                print one snapshot and exit
--json                print current data as JSON
--demo                fake data, for screenshots
```

On macOS with the python.org build, limitop falls back to `certifi` or `/etc/ssl/cert.pem` if Python's own CA bundle is missing.

## License

MIT
