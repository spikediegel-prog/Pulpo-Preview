"""Every importable pulpo subpackage must ship in the installed wheel.

Regression test for the pulpo.packs packaging bug (2026-12-09): the
regulation-pack PRs added pulpo/packs/ and pulpo/__init__.py imports it,
but [tool.setuptools] packages in pyproject.toml never listed it, so the
built wheel did not contain it and `import pulpo` failed on any fresh
install of main >= 2b85e84 with `ModuleNotFoundError: No module named
'pulpo.packs'`. The full test suite runs from the source tree and never
caught it; only an installed-wheel import did.

The check walks the repo tree for real subpackages (directories carrying
an __init__.py) and requires each one to be listed in
[tool.setuptools] packages. That way the next added subpackage fails
this test until its packaging line is added with it.
"""

import tomllib
import unittest
from pathlib import Path


class WheelPackagesTests(unittest.TestCase):
    def test_every_importable_subpackage_is_listed_for_the_wheel(self):
        root = Path(__file__).resolve().parents[1]
        with open(root / "pyproject.toml", "rb") as handle:
            pyproject = tomllib.load(handle)
        listed = pyproject["tool"]["setuptools"]["packages"]

        discovered = set()
        for init in (root / "pulpo").rglob("__init__.py"):
            package = ".".join(init.relative_to(root).parent.parts)
            discovered.add(package)

        missing = sorted(discovered - set(listed))
        self.assertEqual(
            [],
            missing,
            "importable subpackages missing from "
            "[tool.setuptools] packages in pyproject.toml: %s "
            "(they will not ship in the installed wheel)" % missing,
        )


if __name__ == "__main__":
    unittest.main()
