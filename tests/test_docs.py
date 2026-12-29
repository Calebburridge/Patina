"""The examples in the documentation have to work."""

import re
from pathlib import Path

import pytest

from patina.driver import Registry

ROOT = Path(__file__).parent.parent
DOCS = [ROOT / "README.md", ROOT / "DECISIONS.md", *sorted((ROOT / "docs").glob("*.md"))]


def test_the_example_driver_loads(tmp_path):
    text = (ROOT / "docs" / "ADDING_A_PLATFORM.md").read_text(encoding="utf-8")
    (tmp_path / "acme.yaml").write_text(re.search(r"```yaml\n(.*?)```", text, re.S)[1], encoding="utf-8")
    r = Registry(tmp_path)
    assert not r.problems
    d = r.drivers["acme_switch"]
    assert d.error_re and d.secret_re and d.noise_re and d.dangerous_re, "and it inherits what it leaves out"


@pytest.mark.parametrize("path", DOCS, ids=lambda p: p.name)
def test_links_point_to_real_files(path):
    for target in re.findall(r"\]\(([^)#\s]+)[^)]*\)", path.read_text(encoding="utf-8")):
        if not target.startswith(("http:", "https:")):
            assert (path.parent / target).exists(), target
