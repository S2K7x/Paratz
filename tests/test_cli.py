import json
import tempfile
import unittest
from pathlib import Path

from paratz.cli import main
from paratz.roe import write_template


class TestCli(unittest.TestCase):
    def _roe(self, d: Path) -> Path:
        p = d / "roe.json"
        write_template(p)  # template allows localhost
        return p

    def test_version(self):
        self.assertEqual(main(["version"]), 0)

    def test_scan_in_scope(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            roe = self._roe(d)
            out = d / "out"
            code = main(
                ["scan", "--target", "http://localhost/", "--roe", str(roe), "--out-dir", str(out)]
            )
            self.assertEqual(code, 0)
            self.assertTrue((out / "report.md").exists())
            sarif = json.loads((out / "findings.sarif").read_text())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue((out / "audit.jsonl").exists())

    def test_scan_out_of_scope_refused(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            roe = self._roe(d)
            out = d / "out"
            code = main(
                [
                    "scan",
                    "--target",
                    "https://not-authorized.example.com/",
                    "--roe",
                    str(roe),
                    "--out-dir",
                    str(out),
                ]
            )
            self.assertEqual(code, 3)  # refused, out of scope

    def test_scan_missing_roe(self):
        with tempfile.TemporaryDirectory() as d:
            code = main(["scan", "--target", "http://localhost/", "--roe", str(Path(d) / "nope.json")])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
