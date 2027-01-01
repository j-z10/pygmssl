import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def snippets():
    for name in ("README.md", "docs/api.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        blocks = re.findall(r"^```python\n(.*?)^```", text, re.M | re.S)
        if not blocks:
            raise ValueError(f"No examples found in {name}")
        for index, block in enumerate(blocks, 1):
            yield pytest.param(block, id=f"{name}-{index}")


@pytest.mark.parametrize("example", list(snippets()))
def test_documented_example(example):
    subprocess.run([sys.executable, "-X", "utf8", "-c", example], check=True, timeout=30)
