"""PSAT import hygiene: no submodule may reach back into the package namespace.

`pulpo/psat/__init__.py` eagerly re-exports the submodules, so a
`from pulpo.psat import <name>` inside a submodule reads the
partially-initialized package at import time. Submodules must import each
other by dotted submodule path instead (e.g. `from pulpo.psat.flags import
PUSH`), or not at all when the import is unused.

Regression test for the circular import removed 2026-12-07: `envelope.py`
and `node.py` both carried an unused `from pulpo.psat import flags`, the only
attribute-level circular import in the package.
"""

import ast
import os
import unittest


PSAT_DIR = os.path.join(os.path.dirname(__file__), "..", "pulpo", "psat")


class TestPsatImports(unittest.TestCase):
    def test_no_package_namespace_import(self):
        offenders = []
        for name in sorted(os.listdir(PSAT_DIR)):
            if not name.endswith(".py"):
                continue
            path = os.path.join(PSAT_DIR, name)
            with open(path, encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 0:
                    if node.module == "pulpo.psat":
                        offenders.append(f"{name}:{node.lineno}")
        self.assertEqual(offenders, [])

    def test_package_imports_cleanly(self):
        import pulpo.psat  # noqa: F401  (the import itself is the test)

        self.assertTrue(hasattr(pulpo.psat, "take_over"))


if __name__ == "__main__":
    unittest.main()
