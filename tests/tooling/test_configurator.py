"""Offline browser configurator checks; all profiles are synthetic."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

from tools import config_line


ROOT = Path(__file__).resolve().parents[2]
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node отсутствует: требуется Node.js 26 для configurator")
class ConfiguratorTests(unittest.TestCase):
    def test_node_core_suite(self):
        result = subprocess.run(
            [NODE, "--test", "tests/configurator/"], cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            timeout=120, check=False,
            env={**os.environ, "PYTHON": sys.executable},
        )
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_javascript_encoder_matches_python_decoder(self):
        # JSON contains only deliberately public fixtures generated in helpers.
        script = """
import {config, loadCore, withInterface} from './tests/configurator/helpers.mjs';
const api = loadCore();
const texts = [config, config.replaceAll('\\n', ' \\t\\r\\n'),
  withInterface(config, 'Jc = 3\\nJmin = 40\\nJmax = 70\\nI1 = <r 80><t>'),
  '# UTF-8: синтетический комментарий\\n' + config];
process.stdout.write(JSON.stringify(texts.map(text => ({
  text: api.normalizeConfig(text), line: api.encodeConfigLine(text)
}))));
"""
        result = subprocess.run(
            [NODE, "--input-type=module", "-e", script], cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        records = json.loads(result.stdout)
        self.assertEqual(len(records), 4)
        for record in records:
            with self.subTest(kind="unicode" if not record["text"].isascii() else "ascii"):
                expected = record["text"].encode("utf-8")
                self.assertEqual(config_line.decode(record["line"]), expected)
                cli = subprocess.run(
                    [sys.executable, "-B", "tools/config_line.py", "decode"],
                    cwd=ROOT, input=record["line"].encode("ascii"),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=10, check=False,
                )
                self.assertEqual(cli.returncode, 0, cli.stderr.decode("ascii", "replace"))
                self.assertEqual(cli.stdout, expected)


if __name__ == "__main__":
    unittest.main()
