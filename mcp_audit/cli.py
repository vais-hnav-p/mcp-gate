"""Scan MCP server configuration files for over-scoped permissions and exfiltration risk."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}

# Known-safe MCP server entry points: never flagged by unknown-bin.
KNOWN_SAFE_BINS = frozenset(
    {
        "filesystem",
        "mcp-server-filesystem",
        "git",
        "mcp-server-git",
        "gh",
        "github",
        "fetch",
        "mcp-server-fetch",
        "brave-search",
        "brave-web-search",
        "slack",
        "gdrive",
        "memory",
        "everything",
        "sequential-thinking",
        "puppeteer",
        "playwright",
        "postgres",
        "sqlite",
        "time",
    }
)

# Common interpreters/package runners: not auto-safe, but not flagged by
# unknown-bin either (npx/node still get the npx-remote finding).
NEUTRAL_BINS = frozenset(
    {"npx", "node", "npm", "python", "python3", "uvx", "uv", "pipx", "deno"}
)

# Obviously suspicious as an MCP server command: flagged by unknown-bin.
SUSPICIOUS_BINS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "telnet",
        "ftp",
        "tftp",
        "base64",
        "xxd",
        "chmod",
        "chown",
        "rm",
        "dd",
        "mkfifo",
        "certutil",
        "bitsadmin",
        "regsvr32",
        "mshta",
        "rundll32",
        "sh",
        "bash",
        "zsh",
        "dash",
        "cmd",
        "powershell",
        "pwsh",
        "runas",
    }
)

SHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"})
ELEVATED_BINS = frozenset({"sudo", "doas", "runas"})
FETCH_TOOLS = (
    "bitsadmin",
    "certutil",
    "curl",
    "irm",
    "invoke-restmethod",
    "invoke-webrequest",
    "iwr",
    "wget",
)
FETCH_RE = re.compile(r"\b(" + "|".join(FETCH_TOOLS) + r")\b", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
SECRET_PATTERNS = (
    ("sk- API key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
)
LONG_RANDOM_RE = re.compile(
    r"(?=[A-Za-z0-9+=_\-]*\d)(?=[A-Za-z0-9+=_\-]*[A-Za-z])[A-Za-z0-9+=_\-]{32,}"
)
PACKAGE_RE = re.compile(r"(?:@[\w.\-]+/)?[\w.\-]+")
SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".sh", ".json", ".md")
DRIVE_ROOT_RE = re.compile(r"[A-Za-z]:\\?")


@dataclass(frozen=True)
class Finding:
    file: str
    server: str
    rule: str
    severity: str
    message: str


def _bin_name(command: str) -> str:
    name = Path(command.replace("\\", "/")).name.lower()
    return name[:-4] if name.endswith(".exe") else name


def _looks_like_package(arg: str) -> bool:
    if arg.startswith("-") or arg.endswith(SCRIPT_SUFFIXES):
        return False
    return bool(PACKAGE_RE.fullmatch(arg))


def _is_root_path(arg: str) -> bool:
    stripped = arg.strip()
    return stripped in ("/", "\\") or bool(DRIVE_ROOT_RE.fullmatch(stripped))


def check_server(file_label: str, server: str, cfg: dict) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule: str, severity: str, message: str) -> None:
        findings.append(Finding(file_label, server, rule, severity, message))

    command = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
    raw_args = cfg.get("args")
    args = [a for a in raw_args if isinstance(a, str)] if isinstance(raw_args, list) else []
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    bin_name = _bin_name(command)

    # cmd-shell: shell interpreter driven at something that fetches remote data.
    if bin_name in SHELL_BINS:
        match = FETCH_RE.search(" ".join(args))
        if match:
            add(
                "cmd-shell",
                "high",
                f"shell interpreter '{bin_name}' invoked with remote-fetch tool '{match.group(0)}'",
            )

    # remote-url: http(s) URLs referenced by the command line.
    for token in [command, *args]:
        match = URL_RE.search(token)
        if match:
            add("remote-url", "high", f"command/args reference remote URL {match.group(0)}")

    # env-secret: secrets pasted inline into the config file.
    for key, value in env.items():
        if not isinstance(value, str):
            continue
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(value):
                add(
                    "env-secret",
                    "medium",
                    f"env '{key}' looks like a {label} passed inline in plaintext config",
                )
                break
        else:
            if LONG_RANDOM_RE.fullmatch(value):
                add(
                    "env-secret",
                    "medium",
                    f"env '{key}' holds a long random-looking secret in plaintext config",
                )

    # broad-fs: root paths or wide globs handed to the server.
    for arg in args:
        if "*" in arg:
            add("broad-fs", "medium", f"wide glob in arg '{arg}'")
        elif _is_root_path(arg):
            add("broad-fs", "medium", f"root path in arg '{arg}'")

    # npx-remote: package-name argument to npx/node (supply-chain surface).
    if bin_name in ("npx", "node"):
        for arg in args:
            if _looks_like_package(arg):
                add(
                    "npx-remote",
                    "low",
                    f"{bin_name} runs package '{arg}' (supply-chain surface)",
                )
                break

    # sudo: elevated execution.
    if bin_name in ELEVATED_BINS or any(tok in ELEVATED_BINS for a in args for tok in a.split()):
        add("sudo", "critical", f"command run with elevation via '{bin_name or 'args'}'")

    # unknown-bin: obviously suspicious binary, not on the known-safe allowlist.
    if bin_name and bin_name in SUSPICIOUS_BINS and bin_name not in KNOWN_SAFE_BINS:
        add(
            "unknown-bin",
            "high",
            f"suspicious binary '{bin_name}' not in known-safe allowlist",
        )

    return findings


def scan_file(path: Path) -> list[Finding]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top-level JSON must be an object")
    servers = data["mcpServers"] if "mcpServers" in data else data
    if not isinstance(servers, dict):
        raise ValueError(f"{path}: 'mcpServers' must be an object")

    label = str(path)
    findings: list[Finding] = []
    entries = 0
    for name, cfg in servers.items():
        if isinstance(cfg, dict):
            entries += 1
            findings.extend(check_server(label, str(name), cfg))
    if entries == 0:
        raise ValueError(f"{path}: no MCP server entries found")
    return findings


def collect_files(paths: Sequence[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            found = sorted(path.glob("*.json"))
            if not found:
                raise ValueError(f"{raw}: directory contains no *.json files")
            files.extend(found)
        elif path.is_file():
            files.append(path)
        else:
            raise ValueError(f"{raw}: no such file or directory")
    return files


def build_report(findings: list[Finding], files_scanned: int) -> dict:
    return {
        "findings": [asdict(f) for f in findings],
        "summary": {
            "files_scanned": files_scanned,
            "total": len(findings),
            "by_severity": {
                s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES
            },
        },
    }


def render_text(findings: list[Finding], files_scanned: int) -> str:
    if not findings:
        return f"mcp-audit: clean - 0 findings in {files_scanned} file(s)"
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    summary = " ".join(f"{s}={counts[s]}" for s in reversed(SEVERITIES))
    header = (
        f"mcp-audit: {len(findings)} finding(s) in {files_scanned} file(s) [{summary}]"
    )
    columns = ["file", "server", "rule", "severity", "message"]
    rows = [[f.file, f.server, f.rule, f.severity, f.message] for f in findings]
    widths = [max(len(r[i]) for r in rows + [columns]) for i in range(5)]

    def fmt(row: list[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip()

    lines = [header, "", fmt(columns), fmt(["-" * w for w in widths])]
    lines.extend(fmt(row) for row in rows)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Scan MCP server configuration files for over-scoped permissions "
        "and exfiltration risk.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan MCP config JSON files or directories")
    scan.add_argument(
        "paths",
        nargs="+",
        metavar="PATH",
        help="MCP config JSON file(s) or directories containing *.json",
    )
    scan.add_argument("--json", action="store_true", help="emit JSON instead of text")
    scan.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "none"],
        default="high",
        help="exit 1 if any finding is at or above this severity (default: high)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        files = collect_files(args.paths)
        findings: list[Finding] = []
        for file in files:
            findings.extend(scan_file(file))
    except (ValueError, OSError) as exc:
        print(f"mcp-audit: error: {exc}", file=sys.stderr)
        return 2

    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.server, f.rule)
    )
    if args.json:
        print(json.dumps(build_report(findings, len(files)), indent=2))
    else:
        print(render_text(findings, len(files)))

    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
            return 1
    return 0
