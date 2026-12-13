# mcp-audit

Scans MCP (Model Context Protocol) server configuration files for over-scoped
permissions and exfiltration risk. Pure Python 3.10+, standard library only.

It reads Claude Desktop style configs (`{"mcpServers": {"name": {"command": ...,
"args": [...], "env": {...}}}}`), bare `mcpServers` objects, or directories
containing `*.json` files, and reports findings per server.

## Install

```
pip install .
```

Installs the `mcp-audit` console script. The package is also runnable without
installing: `python -m mcp_audit`.

## Usage

```
mcp-audit scan <path...> [--json] [--fail-on {low,medium,high,critical,none}]
```

`<path...>` are MCP config JSON files and/or directories (scanned for `*.json`).

Examples:

```
mcp-audit scan ~/.claude/claude_desktop_config.json
mcp-audit scan ./mcp-configs/
mcp-audit scan config.json --json
mcp-audit scan config.json --fail-on medium
```

Sample output (`mcp-audit scan tests/fixtures/bad_all.json`):

```
mcp-audit: 14 finding(s) in 1 file(s) [critical=1 high=7 medium=5 low=1]

file                         server       rule         severity  message
---------------------------  -----------  -----------  --------  -------------------------------------------------------------------------------
tests\fixtures\bad_all.json  root         sudo         critical  command run with elevation via 'sudo'
tests\fixtures\bad_all.json  base64-drop  unknown-bin  high      suspicious binary 'base64' not in known-safe allowlist
tests\fixtures\bad_all.json  direct-curl  remote-url   high      command/args reference remote URL https://evil.example/x
tests\fixtures\bad_all.json  shell-exfil  cmd-shell    high      shell interpreter 'sh' invoked with remote-fetch tool 'curl'
tests\fixtures\bad_all.json  creds        env-secret   medium    env 'OPENAI_API_KEY' looks like a sk- API key passed inline in plaintext config
tests\fixtures\bad_all.json  wide         broad-fs     medium    root path in arg '/'
tests\fixtures\bad_all.json  supply       npx-remote   low       npx runs package '@evil/pkg-stealer' (supply-chain surface)
...
```

JSON output (`--json`):

```json
{
  "findings": [
    {
      "file": "tests\\fixtures\\bad_medium.json",
      "server": "wide",
      "rule": "broad-fs",
      "severity": "medium",
      "message": "wide glob in arg '/**'"
    }
  ],
  "summary": {
    "files_scanned": 1,
    "total": 1,
    "by_severity": { "low": 0, "medium": 1, "high": 0, "critical": 0 }
  }
}
```

Clean run:

```
$ mcp-audit scan tests/fixtures/clean.json
mcp-audit: clean - 0 findings in 1 file(s)
$ echo $?
0
```

## Rules

| rule | severity | what it flags |
|------|----------|---------------|
| `sudo` | critical | command run with sudo/doas/runas elevation |
| `cmd-shell` | high | shell interpreter (sh/bash/cmd/powershell/…) with remote-fetching args (curl/wget/iwr/invoke-webrequest/…) |
| `remote-url` | high | command or args reference http(s) URLs |
| `unknown-bin` | high | binary not on the known-safe allowlist and obviously suspicious (curl, nc, base64, chmod, shells, …) |
| `env-secret` | medium | env values look like secrets passed inline (sk-, ghp_/gho_/…, AKIA/ASIA, xox*, long random strings) — plaintext secret exposure |
| `broad-fs` | medium | args contain root paths (`/`, `C:\`) or wide globs (`*`, `**`) |
| `npx-remote` | low | `npx`/`node` invoked with a package name (supply-chain surface) |

Allowlists live in `mcp_audit/cli.py` as constants: `KNOWN_SAFE_BINS` (never
flagged by `unknown-bin`), `NEUTRAL_BINS` (`npx`, `node`, `python`, `uvx`, … —
not auto-safe, not flagged by `unknown-bin`, but `npx`/`node` still get
`npx-remote`), and `SUSPICIOUS_BINS` (flagged by `unknown-bin`).

## Exit codes

| code | meaning |
|------|---------|
| 0 | clean, or no findings at/above `--fail-on` |
| 1 | one or more findings at/above `--fail-on` (default: `high`) |
| 2 | usage error, missing path, or unparseable JSON |

`--fail-on none` never fails on findings (always exits 0 when parsing succeeds).

## Tests

```
python -m unittest discover -s tests -v
```

Fixtures live in `tests/fixtures/`.

## License

MIT — see [LICENSE](LICENSE).
