"""The GitHub Action: its scan step (ci.py) and action.yml."""

from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fixtures.vulnerable_app import make_app

from paratz import ci, cli, scanning
from paratz.http import InProcessHttpClient, TransportError

ACTION = Path(__file__).resolve().parent.parent / "action.yml"


class TestScanStep(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.app = make_app()

    def step(self, target="http://localhost/item?id=1", roe=None, **inputs):
        """Run the step; returns (outputs, summary, stdout)."""
        roe_file = self.dir / "roe.json"
        data = {"authorized_by": "tests", "scope": {"allowed_hosts": ["localhost"]}, **(roe or {})}
        roe_file.write_text(json.dumps(data))
        files = {n: self.dir / n for n in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
        for f in files.values():
            f.write_text("")
        env = {
            "INPUT_TARGET": target,
            "INPUT_ROE": str(roe_file),
            "INPUT_OUT_DIR": str(self.dir / "out"),
            **{k: str(v) for k, v in files.items()},
            **inputs,
        }

        def scan(*args, **kwargs):
            return scanning.run_scan(*args, **kwargs, http=InProcessHttpClient(self.app))

        out = io.StringIO()
        with (
            mock.patch.object(cli, "run_scan", scan),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(ci.main(env), 0)  # the job fails later, after the upload
        found = re.findall(
            r"^(.+)<<(\w+)\n(.*?)\n\2$", files["GITHUB_OUTPUT"].read_text(), re.MULTILINE
        )
        outputs = {name: value for name, _mark, value in found}
        return outputs, files["GITHUB_STEP_SUMMARY"].read_text(), out.getvalue()

    def test_proven_finding_fails_the_gate_and_is_uploaded(self):
        outputs, summary, _ = self.step()
        self.assertEqual(
            {k: outputs[k] for k in ("exit-code", "status", "proven", "upload")},
            {"exit-code": "1", "status": "complete", "proven": "1", "upload": "true"},
        )
        sarif = json.loads(Path(outputs["sarif"]).read_text())
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CWE-89")
        self.assertTrue(Path(outputs["report"]).is_file())
        self.assertIn("Failed", summary)

    def test_summary_does_not_say_where_the_flaw_is(self):
        # The summary of a public repository's job is public.
        _, summary, _ = self.step()
        for private in ("localhost", "/item", "CWE", "injection", "1=1"):
            self.assertNotIn(private, summary)

    def test_clean_scan_passes_and_uploads_so_old_alerts_close(self):
        outputs, summary, _ = self.step(target="http://localhost/safe?id=1")
        self.assertEqual((outputs["exit-code"], outputs["upload"]), ("0", "true"))
        self.assertIn("Passed", summary)
        self.assertIn("XSS was not tested", summary)

    def test_an_earlier_finding_is_checked_again(self):
        outputs, _, _ = self.step()
        saved = self.dir / "saved.json"
        Path(outputs["proofs"]).rename(saved)
        again, _, _ = self.step(target="http://localhost/safe?id=1", INPUT_RETEST=str(saved))
        self.assertEqual((again["exit-code"], again["proven"], again["upload"]), ("1", "1", "true"))
        # Neither proven nor fixed: an upload would close its alert.
        app = self.app
        self.app = lambda m, path, *a: (404, "") if path == "/item" else app(m, path, *a)
        gone, _, _ = self.step(target="http://localhost/safe?id=1", INPUT_RETEST=str(saved))
        self.assertEqual((gone["exit-code"], gone["upload"]), ("4", "false"))

    def test_gate_input_is_used(self):
        outputs, _, _ = self.step(INPUT_FAIL_ON="critical")
        self.assertEqual((outputs["exit-code"], outputs["proven"]), ("0", "1"))

    def test_scans_that_prove_nothing_are_never_uploaded(self):
        def broken(*_args):
            raise TransportError("down")

        refused, _, _ = self.step(target="http://elsewhere.test/")
        off, _, out = self.step(roe={"impact_level": "off"})
        self.app = broken
        down, _, _ = self.step()
        self.assertEqual((refused["exit-code"], refused["status"]), ("3", "refused"))
        self.assertEqual(refused["sarif"], "")
        self.assertEqual(off["status"], "map-only")
        self.assertIn("::warning", out)
        self.assertEqual((down["exit-code"], down["status"]), ("4", "incomplete"))
        self.assertEqual([r["upload"] for r in (refused, off, down)], ["false"] * 3)

    def test_scan_that_found_no_input_is_not_uploaded(self):
        outputs, summary, _ = self.step(target="http://localhost/")
        self.assertEqual((outputs["status"], outputs["upload"]), ("complete", "false"))
        self.assertIn("nothing was tested", summary)

    def test_an_older_run_in_the_folder_is_not_taken_for_this_one(self):
        self.step()
        for inputs in ({"INPUT_FAIL_ON": "severe"}, {"INPUT_ROE": "missing"}, {"INPUT_TARGET": ""}):
            with self.subTest(inputs):
                outputs, _, _ = self.step(**inputs)
                self.assertEqual((outputs["exit-code"], outputs["status"]), ("2", "not-run"))
                self.assertEqual((outputs["upload"], outputs["sarif"]), ("false", ""))

    def test_crash_is_not_reported_as_a_gate_failure(self):
        with mock.patch.object(ci, "cli_main", side_effect=RuntimeError("boom")):
            outputs, _, _ = self.step()
        self.assertEqual((outputs["exit-code"], outputs["upload"]), ("4", "false"))

    def test_target_text_cannot_issue_workflow_commands(self):
        def evil(_args):
            print("::add-path::/tmp/evil")
            return 0

        with mock.patch.object(ci, "cli_main", evil):
            _, _, out = self.step()
        token = re.match(r"::stop-commands::(\w{32})\n", out).group(1)
        self.assertLess(out.index("::add-path"), out.index(f"\n::{token}::\n"))

    def test_inputs_cannot_add_options(self):
        args = ci.scan_args({"INPUT_TARGET": "--help", "INPUT_OPENAPI": "a.json\n\n b.json "}, "o")
        parsed = cli.build_parser().parse_args(args)
        self.assertEqual(parsed.target, "--help")
        self.assertEqual(parsed.openapi, ["a.json", "b.json"])
        self.assertEqual((parsed.roe, parsed.fail_on), ("paratz.roe.json", "high"))


class TestActionFile(unittest.TestCase):
    """Text checks: the standard library has no YAML parser. CI runs the action itself."""

    text = ACTION.read_text(encoding="utf-8")

    def test_no_expression_is_pasted_into_a_script(self):
        scripts = re.findall(r"^\s*run: (.*)$", self.text, re.MULTILINE)
        self.assertEqual(len(scripts), 2)
        for script in scripts:
            self.assertNotIn("${{", script)
            self.assertNotEqual(script, "|")  # a block would escape this check

    def test_every_input_reaches_the_scan_step(self):
        passed = set(re.findall(r"INPUT_(\w+):", self.text))
        read = set(re.findall(r"_get\(env, [\"'](\w+)", Path(ci.__file__).read_text()))
        self.assertEqual(passed, read)

    def test_declared_outputs_are_written(self):
        used = set(re.findall(r"steps\.scan\.outputs\.([\w-]+)", self.text))
        written = set(
            re.findall(r'^        "([\w-]+)":', Path(ci.__file__).read_text(), re.MULTILINE)
        )
        self.assertEqual(used, written)


if __name__ == "__main__":
    unittest.main()
