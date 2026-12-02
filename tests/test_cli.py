from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

import helpers

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(REPO_ROOT, "src")


def run_cli(*args):
    env = os.environ.copy()
    env["PYTHONPATH"] = SRC
    return subprocess.run(
        [sys.executable, "-m", "pytokencage"] + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=REPO_ROOT,
        timeout=10,
    )


class CliGenerateTest(unittest.TestCase):
    def test_generate_plain_exit_zero(self):
        result = run_cli("generate", "--prefix", "acme")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        token = result.stdout.decode().strip()
        self.assertTrue(token.startswith("acme_"))
        self.assertNotIn(b"\n", result.stdout[:-1])

    def test_generate_json_shape(self):
        result = run_cli("generate", "--prefix", "acme", "--bytes", "32", "--key-id", "--json")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        data = json.loads(result.stdout.decode())
        self.assertIn("token", data)
        self.assertEqual(data["prefix"], "acme")
        self.assertTrue(data["has_key_id"])
        self.assertTrue(data["key_id"])
        self.assertEqual(data["bytes"], 32)

    def test_generate_invalid_prefix_exit_two(self):
        result = run_cli("generate", "--prefix", "ACME")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"pytokencage error", result.stderr)

    def test_generate_weak_entropy_exit_two(self):
        result = run_cli("generate", "--prefix", "acme", "--bytes", "15")
        self.assertEqual(result.returncode, 2)

    def test_version(self):
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"pytokencage 1.0.0", result.stdout)


class CliInspectTest(unittest.TestCase):
    def generate_token(self, *extra):
        result = run_cli("generate", "--prefix", "acme", *(extra or ()))
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout.decode().strip()

    def test_inspect_valid_exit_zero_and_redacted(self):
        token = self.generate_token("--key-id")
        result = run_cli("inspect", token, "--prefix", "acme", "--key-id")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        output = result.stdout.decode()
        self.assertIn("valid true", output)
        self.assertNotIn(token, output)

    def test_inspect_json_never_echoes_token(self):
        token = self.generate_token("--key-id")
        result = run_cli("inspect", token, "--json")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertNotIn(token, result.stdout.decode())
        data = json.loads(result.stdout.decode())
        self.assertNotIn("token", data)
        self.assertTrue(data["valid"])

    def test_inspect_invalid_exit_one(self):
        token = self.generate_token()
        bad = token[:-1] + ("0" if token[-1] != "0" else "1")
        result = run_cli("inspect", bad, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(bad, result.stdout.decode())

    def test_inspect_prefix_mismatch_exit_one(self):
        token = self.generate_token()
        result = run_cli("inspect", token, "--prefix", "other")
        self.assertEqual(result.returncode, 1)

    def test_inspect_never_echoes_invalid_prefix(self):
        body = "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI"
        for left in ("MixedCaseCanary", "Xy9-Q"):
            token = left + "_" + body
            for extra in ((), ("--json",)):
                result = run_cli("inspect", token, *extra)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(left.encode(), result.stdout)
                self.assertNotIn(left.encode(), result.stderr)
                self.assertNotIn(body.encode(), result.stdout)

    def test_show_prefix_only(self):
        token = self.generate_token("--key-id")
        result = run_cli("inspect", token, "--show-prefix-only")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.decode().strip(), "acme")

    def test_show_prefix_only_json(self):
        token = self.generate_token("--key-id")
        result = run_cli("inspect", token, "--show-prefix-only", "--json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout.decode()), {"prefix": "acme", "valid": True})


class CliLintConfigTest(unittest.TestCase):
    def write_config(self, directory, name, data):
        path = os.path.join(directory, name)
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(path, mode) as handle:
            handle.write(data)
        return path

    def test_valid_config_exit_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", '{"prefix":"acme","bytes":32,"key_id":true}\n')
            result = run_cli("lint-config", "--config", path, "--json")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertTrue(json.loads(result.stdout.decode())["valid"])

    def test_invalid_json_exit_one(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", '{"prefix":')
            result = run_cli("lint-config", "--config", path)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"config invalid", result.stdout)

    def test_unknown_key_exit_one(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", '{"prefix":"acme","unexpected":true}')
            result = run_cli("lint-config", "--config", path, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"unknown-key", result.stdout)

    def test_unknown_key_name_never_echoed(self):
        canary = "unit_canary_key_9f3a"
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", '{"prefix":"acme","' + canary + '":1}')
            for extra in ((), ("--json",)):
                result = run_cli("lint-config", "--config", path, *extra)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"unknown-key", result.stdout)
                self.assertNotIn(canary.encode(), result.stdout)
                self.assertNotIn(canary.encode(), result.stderr)

    def test_duplicate_key_exit_one(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", '{"prefix":"acme","prefix":"acme"}')
            result = run_cli("lint-config", "--config", path, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"duplicate-key", result.stdout)

    def test_invalid_utf8_exit_one(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", b"\xff\xfe\x00")
            result = run_cli("lint-config", "--config", path, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"invalid-encoding", result.stdout)

    def test_missing_file_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_cli("lint-config", "--config", os.path.join(directory, "missing.json"))
        self.assertEqual(result.returncode, 2)

    def test_directory_rejected_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_cli("lint-config", "--config", directory)
        self.assertEqual(result.returncode, 2)

    def test_symlink_rejected_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self.write_config(directory, "target.json", '{"prefix":"acme"}')
            link = os.path.join(directory, "linked.json")
            os.symlink(target, link)
            result = run_cli("lint-config", "--config", link)
        self.assertEqual(result.returncode, 2)

    def test_fifo_rejected_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = os.path.join(directory, "config.fifo")
            os.mkfifo(fifo)
            result = run_cli("lint-config", "--config", fifo)
        self.assertEqual(result.returncode, 2)

    def test_oversized_config_rejected_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", b" " * (1024 * 1024 + 1))
            result = run_cli("lint-config", "--config", path)
        self.assertEqual(result.returncode, 2)

    def test_ansi_control_neutralized_in_operational_error(self):
        with tempfile.TemporaryDirectory() as directory:
            evil = os.path.join(directory, "missing-\x1b[31m.json")
            result = run_cli("lint-config", "--config", evil)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"\x1b", result.stderr)
        self.assertNotIn(b"\x1b", result.stdout)

    def test_ansi_and_bidi_neutralized_in_lint_field_names(self):
        evil_key = "bad\x1b[31m\u202ekey"
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", json.dumps({"prefix": "acme", evil_key: True}))
            result = run_cli("lint-config", "--config", path)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(b"\x1b", result.stdout)
        self.assertNotIn("\u202e".encode("utf-8"), result.stdout)

    def test_lone_surrogate_pepper_is_lint_error_not_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", json.dumps({"prefix": "acme", "pepper": "\ud800"}))
            result = run_cli("lint-config", "--config", path)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"invalid-encoding", result.stdout)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_single_pepper_version_conflict_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {
                "prefix": "acme",
                "pepper": helpers.strong_pepper_text(),
                "version": "v1",
                "current_version": "v2",
            }
            path = self.write_config(directory, "config.json", json.dumps(config))
            result = run_cli("lint-config", "--config", path, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"conflict", result.stdout)

    def test_vendor_prefix_requires_opt_in(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.json", '{"prefix":"sk_live"}')
            result = run_cli("lint-config", "--config", path, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"vendor-prefix", result.stdout)

    def test_weak_pepper_not_echoed(self):
        with tempfile.TemporaryDirectory() as directory:
            weak = "a" * 32
            path = self.write_config(directory, "config.json", json.dumps({"prefix": "acme", "pepper": weak}))
            result = run_cli("lint-config", "--config", path, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(weak.encode(), result.stdout)
        self.assertNotIn(weak.encode(), result.stderr)


if __name__ == "__main__":
    unittest.main()
