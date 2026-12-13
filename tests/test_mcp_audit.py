"""Tests for mcp-audit (stdlib unittest only)."""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from mcp_audit import cli

FIXTURES = Path(__file__).resolve().parent / "fixtures"

EXPECTED_RULES = {
    "cmd-shell": "high",
    "remote-url": "high",
    "env-secret": "medium",
    "broad-fs": "medium",
    "npx-remote": "low",
    "sudo": "critical",
    "unknown-bin": "high",
}


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class RuleTests(unittest.TestCase):
    def test_every_rule_fires_on_bad_all(self):
        findings = cli.scan_file(FIXTURES / "bad_all.json")
        severities = {}
        for finding in findings:
            severities.setdefault(finding.rule, finding.severity)
        self.assertEqual(set(severities), set(EXPECTED_RULES))
        for rule, severity in EXPECTED_RULES.items():
            self.assertEqual(severities[rule], severity, rule)

    def test_findings_carry_required_fields(self):
        findings = cli.scan_file(FIXTURES / "bad_all.json")
        self.assertGreater(len(findings), 0)
        for finding in findings:
            self.assertTrue(finding.file.endswith("bad_all.json"))
            self.assertTrue(finding.server)
            self.assertIn(finding.rule, EXPECTED_RULES)
            self.assertIn(finding.severity, cli.SEVERITIES)
            self.assertTrue(finding.message)

    def test_clean_config_has_no_findings(self):
        self.assertEqual(cli.scan_file(FIXTURES / "clean.json"), [])

    def test_clean_config_is_plain_object_form(self):
        # clean.json is wrapped in "mcpServers"; also accept a bare server map.
        with tempfile.TemporaryDirectory() as tmp:
            bare = Path(tmp) / "bare.json"
            bare.write_text(
                json.dumps({"files": {"command": "mcp-server-filesystem",
                                      "args": ["/home/user/docs"]}}),
                encoding="utf-8",
            )
            self.assertEqual(cli.scan_file(bare), [])


class OutputTests(unittest.TestCase):
    def test_json_output_shape(self):
        code, out, _ = run(["scan", str(FIXTURES / "bad_all.json"), "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(set(payload), {"findings", "summary"})
        summary = payload["summary"]
        self.assertEqual(summary["files_scanned"], 1)
        self.assertEqual(summary["total"], len(payload["findings"]))
        self.assertEqual(
            sum(summary["by_severity"].values()), summary["total"]
        )
        for finding in payload["findings"]:
            self.assertEqual(
                set(finding), {"file", "server", "rule", "severity", "message"}
            )

    def test_json_output_clean(self):
        code, out, _ = run(["scan", str(FIXTURES / "clean.json"), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["summary"]["total"], 0)

    def test_default_text_output(self):
        code, out, _ = run(["scan", str(FIXTURES / "bad_all.json")])
        self.assertEqual(code, 1)
        self.assertIn("finding(s)", out)
        self.assertIn("cmd-shell", out)
        self.assertIn("severity", out)
        self.assertIn("mcp-audit: clean", run(
            ["scan", str(FIXTURES / "clean.json")]
        )[1])


class ExitCodeTests(unittest.TestCase):
    def test_clean_exit_0(self):
        code, _, _ = run(["scan", str(FIXTURES / "clean.json")])
        self.assertEqual(code, 0)

    def test_findings_at_default_threshold_exit_1(self):
        code, _, _ = run(["scan", str(FIXTURES / "bad_all.json")])
        self.assertEqual(code, 1)

    def test_fail_on_none_exit_0(self):
        code, _, _ = run(
            ["scan", str(FIXTURES / "bad_all.json"), "--fail-on", "none"]
        )
        self.assertEqual(code, 0)

    def test_low_only_below_default_threshold_exit_0(self):
        code, _, _ = run(["scan", str(FIXTURES / "bad_low.json")])
        self.assertEqual(code, 0)

    def test_low_threshold_catches_low_findings(self):
        code, _, _ = run(
            ["scan", str(FIXTURES / "bad_low.json"), "--fail-on", "low"]
        )
        self.assertEqual(code, 1)

    def test_medium_below_high_threshold_exit_0(self):
        code, _, _ = run(["scan", str(FIXTURES / "bad_medium.json")])
        self.assertEqual(code, 0)
        code, _, _ = run(
            ["scan", str(FIXTURES / "bad_medium.json"), "--fail-on", "medium"]
        )
        self.assertEqual(code, 1)

    def test_missing_path_exit_2(self):
        code, _, err = run(["scan", str(FIXTURES / "does-not-exist.json")])
        self.assertEqual(code, 2)
        self.assertIn("no such file or directory", err)

    def test_invalid_json_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            code, _, err = run(["scan", str(broken)])
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)

    def test_usage_error_exits_2(self):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            cli.main(["scan"])
        self.assertEqual(ctx.exception.code, 2)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(FIXTURES / "clean.json", Path(tmp) / "clean.json")
            code, out, _ = run(["scan", tmp])
            self.assertEqual(code, 0)
            self.assertIn("clean", out)

            empty = Path(tmp) / "empty"
            empty.mkdir()
            code, _, err = run(["scan", str(empty)])
            self.assertEqual(code, 2)
            self.assertIn("no *.json files", err)


if __name__ == "__main__":
    unittest.main()
