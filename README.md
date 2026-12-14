# limitop

A btop/htop-style terminal monitor for **Claude Code** and **Codex** usage limits.

- 5-hour session and weekly windows for both tools (plus Opus/Sonnet weekly when reported)
- Live countdowns to every reset, ticking every second
- Gradient usage bars with an even-pace marker `┃`
- Pace forecast: `▼ 13% under even pace · ~76% at reset` or `▲ on pace to hit limit in 1h38m`
- 24h sparkline of 5-hour usage (Codex history is backfilled from session logs)
- **Live agent status** with animated Claude ✻ and Codex `>_` logos:
  - **working**: the logo shimmers and the spinner turns
  - **needs input**: the logo and panel border flash yellow/red, a banner appears in the header, and the terminal bell rings
  - **your turn**: the logo lights up steady and the Codex prompt cursor blinks
  - **idle / not running**: the logo dims
- A list of every live session, with what it's doing and for how long
- **System panel**: CPU (with a history sparkline), RAM (+ swap), disk, load average, uptime and the
  **top 5 applications** by CPU or memory. Helper processes are counted under their app, so all of
  Chrome's renderers count as one "Google Chrome"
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
| `m` | sort top apps by CPU / memory |

## Where the data comes from

- **Claude** — `https://api.anthropic.com/api/oauth/usage` (the endpoint behind `/usage`), authenticated with your existing Claude Code login: the macOS Keychain item `Claude Code-credentials`, or `~/.claude/.credentials.json` on Linux. Polled every 120s.
- **Codex** — `https://chatgpt.com/backend-api/wham/usage` using `~/.codex/auth.json`, polled every 60s. Falls back to the `rate_limits` snapshots Codex writes into `~/.codex/sessions/**/rollout-*.jsonl`, so it also works offline.

Agent status comes from local files only:

- **Claude** — the live session registry Claude Code keeps in `~/.claude/sessions/<pid>.json` (`busy` / `waiting` / `idle`, plus the reason it's waiting).
- **Codex** — the tail of recent session logs: a turn that started and hasn't completed is *working*; a tool call with no result for 8s+ is shown as *waiting* (usually an approval prompt, but a long-running command looks the same).

System stats are read locally: CPU from the kernel's tick counters (Mach `host_statistics` on macOS, `/proc/stat` on Linux), RAM from `vm_stat` (the same "Memory Used" Activity Monitor shows) or `/proc/meminfo`, disk from the volume that holds your home folder, and per-app CPU from the change in each process's CPU time between samples (every 2s). App CPU is per core, like Activity Monitor, so it can go above 100%.

Credentials are read at runtime and sent only to their own provider. Nothing is stored except usage percentages, kept in `~/.local/state/limitop/` for the history sparkline.

These are undocumented endpoints and may change without notice.

## Options

```
--claude-interval N   seconds between Claude polls (default 120)
--codex-interval N    seconds between Codex polls (default 60)
--no-claude / --no-codex
--no-agents           hide the logos / live agent status
--no-system           hide the CPU / RAM / disk / top apps panel
--no-bell             don't ring the bell when an agent needs input
--notify              desktop notification when an agent needs input or finishes
--codex-logs-only     read Codex limits from session logs only
--offline             no network; Codex logs + cached data
--once                print one snapshot and exit
--json                print current data as JSON ({"usage": [...], "system": {...}};
                      a plain usage list with --no-system)
--demo                fake data that cycles through every agent state
```

On macOS with the python.org build, limitop falls back to `certifi` or `/etc/ssl/cert.pem` if Python's own CA bundle is missing.

## License

MIT
