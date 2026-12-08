"""Onboarding: host sizing, the model suggestion, the checklist/tips, and the
CLI/UI entry points (``paratz setup``, ``paratz doctor``, ``/api/onboarding``).

Hardware is faked with ``HostProfile`` values so the tests mean the same thing
on every machine; nothing here calls nvidia-smi or a real Ollama.
"""

from __future__ import annotations

import http.client
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from paratz import onboarding
from paratz.hostinfo import GpuInfo, HostProfile, OllamaStatus, ollama_base_url, probe_ollama
from paratz.llm.config import template_for
from paratz.llm.sizing import estimate_need_gb, fit_warning, memory_budget, recommend
from paratz.roe import TEMPLATE as ROE_TEMPLATE


def host(ram=None, free=None, gpu=None, kind="nvidia"):
    gpus = [GpuInfo(name="test gpu", vram_gb=gpu, kind=kind)] if gpu else []
    return HostProfile(
        os="Test", arch="x86_64", cpu_count=8, ram_gb=ram, ram_available_gb=free, gpus=gpus
    )


NO_ENV: dict[str, str] = {}


class TestSizing(unittest.TestCase):
    def rec(self, h, env=NO_ENV, ollama=None):
        return recommend(h, ollama, env)

    def test_gpu_picks_the_largest_tier_that_fits_vram(self):
        self.assertEqual(self.rec(host(32, 20, gpu=12)).model, "ollama/qwen2.5-coder:7b")
        self.assertEqual(self.rec(host(64, 40, gpu=24)).model, "ollama/qwen2.5-coder:14b")
        self.assertEqual(self.rec(host(128, 90, gpu=48)).model, "ollama/qwen2.5-coder:32b")

    def test_never_suggests_more_than_the_budget(self):
        for vram in (2, 4, 6, 8, 12, 16, 24, 48):
            r = self.rec(host(64, 60, gpu=vram))
            self.assertLessEqual(r.need_gb, r.budget_gb, vram)

    def test_apple_unified_memory(self):
        r = self.rec(host(16, None, gpu=16 * 0.66, kind="apple"))
        self.assertEqual(r.model, "ollama/qwen2.5-coder:7b")
        self.assertEqual(r.accelerator, "apple")

    def test_cpu_only_uses_half_the_ram_and_free_memory(self):
        r = self.rec(host(16, 12))
        self.assertEqual(r.accelerator, "cpu")
        self.assertEqual(r.budget_gb, 8.0)
        self.assertEqual(r.model, "ollama/qwen2.5-coder:7b")
        # Little free memory right now lowers the budget.
        self.assertEqual(self.rec(host(16, 3)).model, "ollama/qwen2.5-coder:1.5b")

    def test_cpu_only_is_capped_at_7b_even_with_lots_of_ram(self):
        r = self.rec(host(128, 120))
        self.assertEqual(r.model, "ollama/qwen2.5-coder:7b")
        self.assertIn("too slowly on a CPU", r.reason)

    def test_too_small_stays_offline(self):
        r = self.rec(host(2, 1))
        self.assertIsNone(r.model)
        self.assertEqual(r.label, "Offline")

    def test_unknown_hardware_is_conservative(self):
        r = self.rec(host())
        self.assertEqual(r.model, "ollama/qwen2.5-coder:3b")

    def test_budget_override_can_lower_but_not_raise(self):
        h = host(64, 60, gpu=24)
        self.assertEqual(memory_budget(h, {"PARATZ_MODEL_BUDGET_GB": "5"})[0], 5.0)
        self.assertEqual(
            self.rec(h, {"PARATZ_MODEL_BUDGET_GB": "5"}).model, "ollama/qwen2.5-coder:3b"
        )
        small = host(32, 20, gpu=8)
        self.assertEqual(memory_budget(small, {"PARATZ_MODEL_BUDGET_GB": "100"})[0], 7.2)
        self.assertEqual(memory_budget(small, {"PARATZ_MODEL_BUDGET_GB": "junk"})[0], 7.2)
        # When nothing could be measured, the override is the budget.
        self.assertEqual(memory_budget(host(), {"PARATZ_MODEL_BUDGET_GB": "6"})[0], 6.0)

    def test_installed_model_needs_no_download(self):
        ollama = OllamaStatus(
            True,
            "http://127.0.0.1:11434",
            "0.5",
            {"qwen2.5-coder:7b": 4.7, "phi3:3.8b": 2.2, "llama3:70b": 40.0},
        )
        r = self.rec(host(32, 20, gpu=12), ollama=ollama)
        self.assertTrue(r.installed)
        self.assertIsNone(r.pull_command)
        self.assertEqual(r.installed_alternatives, ["phi3:3.8b"])  # 70b does not fit
        r = self.rec(host(32, 20, gpu=12))
        self.assertEqual(r.pull_command, "ollama pull qwen2.5-coder:7b")

    def test_estimates_and_fit_warning(self):
        self.assertAlmostEqual(estimate_need_gb("ollama/llama3:70b"), 52.6, places=1)
        self.assertEqual(estimate_need_gb("ollama/custom", {"custom": 10.0}), 12.5)
        self.assertIsNone(estimate_need_gb("ollama/custom"))
        h = host(32, 20, gpu=12)
        self.assertIn("needs about", fit_warning("ollama/qwen2.5-coder:32b", h, env=NO_ENV))
        self.assertIsNone(fit_warning("ollama/qwen2.5-coder:7b", h, env=NO_ENV))
        self.assertIsNone(fit_warning("anthropic/claude-x", h, env=NO_ENV))  # hosted: not our RAM

    def test_models_template_uses_the_suggested_model(self):
        cfg = template_for("ollama/qwen2.5-coder:3b", "http://127.0.0.1:11434")
        self.assertEqual(cfg["default"]["model"], "ollama/qwen2.5-coder:3b")
        self.assertEqual(cfg["roles"]["coordinator"]["model"], "ollama/qwen2.5-coder:3b")
        self.assertIn("_coordinator_powered_up_example", cfg["roles"])
        self.assertEqual(template_for()["default"]["model"], "ollama/qwen2.5-coder:7b")


class _FakeOllama(BaseHTTPRequestHandler):
    def do_GET(self):
        body = {
            "/api/version": {"version": "0.9.0"},
            "/api/tags": {
                "models": [{"name": "qwen2.5-coder:3b", "size": 1986 * 1024**2}, {"bad": 1}]
            },
        }.get(self.path)
        data = json.dumps(body).encode()
        self.send_response(200 if body else 404)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class TestHostInfo(unittest.TestCase):
    def test_ollama_base_url(self):
        self.assertEqual(ollama_base_url({}), "http://127.0.0.1:11434")
        self.assertEqual(ollama_base_url({"OLLAMA_HOST": "0.0.0.0:1234"}), "http://127.0.0.1:1234")
        self.assertEqual(ollama_base_url({"OLLAMA_HOST": "https://box:1/"}), "https://box:1")

    def test_probe_ollama(self):
        server = HTTPServer(("127.0.0.1", 0), _FakeOllama)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            status = probe_ollama(f"http://127.0.0.1:{server.server_address[1]}")
        finally:
            server.shutdown()
            server.server_close()
        self.assertTrue(status.reachable)
        self.assertEqual(status.version, "0.9.0")
        self.assertEqual(status.models, {"qwen2.5-coder:3b": 1.9})

    def test_probe_ollama_down(self):
        server = HTTPServer(("127.0.0.1", 0), _FakeOllama)
        port = server.server_address[1]
        server.server_close()  # nothing listens there now
        self.assertFalse(probe_ollama(f"http://127.0.0.1:{port}").reachable)


def run(status, directory="d", proven=0):
    return SimpleNamespace(status=status, directory=directory, proven=proven)


class TestChecklistAndTips(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def steps(self, runs=(), env=NO_ENV, rec=None):
        return {s.id: s for s in onboarding.checklist(self.project, list(runs), env, rec)}

    def test_fresh_project(self):
        steps = self.steps()
        self.assertFalse(any(s.done for s in steps.values()))
        self.assertEqual(steps["roe"].command, "paratz init-roe")
        self.assertTrue(steps["model"].optional)

    def test_progress_is_derived_from_files(self):
        roe = json.loads(json.dumps(ROE_TEMPLATE))
        (self.project / "paratz.roe.json").write_text(json.dumps(roe))
        self.assertEqual(onboarding.roe_state(self.project)[0], "template")
        self.assertFalse(self.steps()["roe"].done)
        roe["authorized_by"] = "alice@example.com"
        roe.pop("accounts")
        (self.project / "paratz.roe.json").write_text(json.dumps(roe))
        steps = self.steps(runs=[run("complete")], env={"PARATZ_MODEL": "ollama/x:3b"})
        self.assertTrue(steps["setup"].done)
        self.assertTrue(steps["roe"].done)
        self.assertTrue(steps["model"].done)
        self.assertTrue(steps["scan"].done)
        (self.project / "paratz.roe.json").write_text("{")
        self.assertEqual(onboarding.roe_state(self.project)[0], "invalid")

    def test_refused_scan_does_not_count_as_first_scan(self):
        self.assertFalse(self.steps(runs=[run("refused")])["scan"].done)

    def test_models_file_is_read(self):
        (self.project / "paratz.models.json").write_text(
            json.dumps(template_for("ollama/qwen2.5-coder:3b"))
        )
        source, models = onboarding.configured_models(self.project, {})
        self.assertEqual(source, "file")
        self.assertEqual(models, ["ollama/qwen2.5-coder:3b"])  # "_" keys are comments

    def test_tips_follow_the_user(self):
        h = host(32, 20, gpu=12)
        rec = recommend(h, None, NO_ENV)
        ids = lambda runs, **kw: [
            t.id for t in onboarding.tips(self.project, runs, h, None, rec, kw.get("env", NO_ENV))
        ]
        self.assertEqual(ids([]), [])
        self.assertIn("zero-is-a-result", ids([run("complete")]))
        self.assertIn("try-a-model", ids([run("complete")]))
        self.assertIn("refused", ids([run("refused")]))
        self.assertIn("incomplete", ids([run("incomplete")]))
        many = [run("complete", "same", 1)] * 3
        self.assertIn("out-dir-per-scan", ids(many))
        self.assertIn("ci-gate", ids(many))
        self.assertNotIn("zero-is-a-result", ids(many))
        too_big = ids([], env={"PARATZ_MODEL": "ollama/qwen2.5-coder:32b"})
        self.assertEqual(too_big[0], "too-big:ollama/qwen2.5-coder:32b")

    def test_tips_about_ollama(self):
        h = host(32, 20, gpu=12)
        env = {"PARATZ_MODEL": "ollama/qwen2.5-coder:7b"}
        down = OllamaStatus(False, "http://127.0.0.1:11434")
        up = OllamaStatus(True, "http://127.0.0.1:11434", "1", {})
        self.assertIn(
            "ollama-down", [t.id for t in onboarding.tips(self.project, [], h, down, None, env)]
        )
        self.assertIn(
            "pull:qwen2.5-coder:7b",
            [t.id for t in onboarding.tips(self.project, [], h, up, None, env)],
        )

    def test_cli_tips_are_rate_limited_and_quiet_off_terminal(self):
        env = {"PARATZ_HOME": str(self.project / "state.json")}
        tip = onboarding.Tip("t1", "info", "hello")
        self.assertIsNotNone(onboarding.next_cli_tip([tip], env))
        self.assertIsNotNone(onboarding.next_cli_tip([tip], env))
        self.assertIsNone(onboarding.next_cli_tip([tip], env))
        warn = onboarding.Tip("w", "warn", "careful")
        for _ in range(4):
            self.assertIsNotNone(onboarding.next_cli_tip([warn], env))  # warnings always show
        tty = SimpleNamespace(isatty=lambda: True)
        self.assertTrue(onboarding.tips_enabled({}, tty))
        self.assertFalse(onboarding.tips_enabled({"PARATZ_NO_TIPS": "1"}, tty))
        self.assertFalse(onboarding.tips_enabled({"CI": "true"}, tty))
        self.assertFalse(onboarding.tips_enabled({}, io.StringIO()))


def fake_context():
    h = host(32, 20, gpu=12)
    ollama = OllamaStatus(False, "http://127.0.0.1:11434")
    return h, ollama, recommend(h, ollama, NO_ENV)


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)
        patcher = mock.patch("paratz.cli._host_context", side_effect=lambda *a, **k: fake_context())
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def main(self, *argv):
        from paratz.cli import main

        out = io.StringIO()
        with redirect_stdout(out):
            code = main(list(argv))
        return code, out.getvalue()

    def test_no_command_welcomes(self):
        code, out = self.main()
        self.assertEqual(code, 0)
        self.assertIn("paratz setup", out)

    def test_setup_non_interactive_writes_files_sized_to_the_host(self):
        code, out = self.main("setup", "--yes", "--project-dir", str(self.project))
        self.assertEqual(code, 0)
        models = json.loads((self.project / "paratz.models.json").read_text())
        self.assertEqual(models["default"]["model"], "ollama/qwen2.5-coder:7b")
        self.assertTrue((self.project / "paratz.roe.json").exists())
        self.assertIn("ollama pull qwen2.5-coder:7b", out)
        # Re-running never overwrites.
        (self.project / "paratz.roe.json").write_text("{}")
        self.main("setup", "--yes", "--project-dir", str(self.project))
        self.assertEqual((self.project / "paratz.roe.json").read_text(), "{}")

    def test_setup_offline(self):
        self.main("setup", "--yes", "--offline", "--project-dir", str(self.project))
        self.assertFalse((self.project / "paratz.models.json").exists())

    def test_init_models_uses_the_suggestion_or_explicit_model(self):
        out_file = self.project / "m.json"
        self.main("init-models", "--out", str(out_file))
        self.assertEqual(
            json.loads(out_file.read_text())["default"]["model"], "ollama/qwen2.5-coder:7b"
        )
        self.main(
            "init-models", "--out", str(out_file), "--force", "--model", "ollama/qwen2.5-coder:1.5b"
        )
        self.assertEqual(
            json.loads(out_file.read_text())["default"]["model"], "ollama/qwen2.5-coder:1.5b"
        )

    def test_doctor(self):
        code, out = self.main(
            "doctor", "--project-dir", str(self.project), "--runs-dir", str(self.project / "runs")
        )
        self.assertEqual(code, 0)
        self.assertIn("Next step: Set up Paratz on this machine", out)
        code, out = self.main(
            "doctor", "--json", "--project-dir", str(self.project), "--runs-dir", str(self.project)
        )
        report = json.loads(out)
        self.assertEqual(report["recommendation"]["model"], "ollama/qwen2.5-coder:7b")
        self.assertIn("roe", [s["id"] for s in report["steps"]])


class TestOnboardingApi(unittest.TestCase):
    def test_endpoint(self):
        from paratz.web.server import make_server

        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch("paratz.web.server.detect_host", return_value=host(32, 20, gpu=12)),
            mock.patch(
                "paratz.web.server.probe_ollama",
                return_value=OllamaStatus(False, "http://127.0.0.1:11434"),
            ),
        ):
            server = make_server(d, port=0, quiet=True, project_root=d)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
                conn.request(
                    "GET",
                    "/api/onboarding",
                    headers={"Host": f"127.0.0.1:{server.server_address[1]}"},
                )
                resp = conn.getresponse()
                data = json.loads(resp.read())
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(data["recommendation"]["model"], "ollama/qwen2.5-coder:7b")
        self.assertEqual(data["host"]["accelerator"], "nvidia")
        self.assertEqual(
            [s["id"] for s in data["steps"]], ["setup", "roe", "model", "scan", "review"]
        )
        self.assertFalse(data["ollama"]["reachable"])


if __name__ == "__main__":
    unittest.main()
