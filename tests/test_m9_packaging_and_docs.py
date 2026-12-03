"""Phase 2 (M9) tests for Python packaging metadata and executable README/example docs."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestM9PackagingAndDocs(unittest.TestCase):
    """Covers Issue C (pyproject.toml Python compatibility) and Issue D (README examples)."""

    def test_pyproject_requires_python_310_plus_and_optional_extras(self) -> None:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        proj = data["project"]
        self.assertEqual(proj["requires-python"], ">=3.10")
        classifiers = proj["classifiers"]
        self.assertNotIn("Programming Language :: Python :: 3.8", classifiers)
        self.assertNotIn("Programming Language :: Python :: 3.9", classifiers)
        self.assertIn("Programming Language :: Python :: 3.10", classifiers)
        self.assertIn("Programming Language :: Python :: 3.12", classifiers)
        self.assertIn("embeddings", proj["optional-dependencies"])
        self.assertIn("postgres", proj["optional-dependencies"])

    def test_readme_python_examples_execute_cleanly(self) -> None:
        readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("/ecotrace-ai/", readme_text)
        code_blocks = re.findall(r"```python\n(.*?)```", readme_text, flags=re.DOTALL)
        self.assertGreaterEqual(len(code_blocks), 3)

        with tempfile.TemporaryDirectory() as tmpdir:
            cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                for idx, block in enumerate(code_blocks):
                    ns = {}
                    exec(compile(block, f"README_block_{idx}", "exec"), ns, ns)
            finally:
                os.chdir(cwd)

    def test_core_examples_execute_without_errors(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        for rel in (
            "examples/basic_tracking.py",
            "examples/provider_usage.py",
            "examples/decorator_usage.py",
            "examples/ecotrace_demo.py",
            "examples/standalone_chatbot.py",
        ):
            proc = subprocess.run(
                [sys.executable, str(ROOT / rel)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Example {rel} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
