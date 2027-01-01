"""Map installed package paths to tracked sources before uploading Cobertura XML."""
import os
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def normalize(path, directory, suffix):
    tree = ET.parse(path)
    root = tree.getroot()
    sources = root.find("sources")
    sources.clear()
    ET.SubElement(sources, "source").text = "."
    expected = {p.relative_to(ROOT) for p in (ROOT / directory).rglob(f"*{suffix}")}
    seen = set()
    for cls in root.iter("class"):
        filename = cls.attrib["filename"].replace("\\", "/")
        matches = [p for p in expected if ("/" + filename).endswith("/" + p.as_posix().removeprefix("src/"))]
        if len(matches) != 1:
            raise ValueError(f"Unknown coverage path: {filename}")
        target = matches[0]
        cls.set("filename", target.as_posix())
        seen.add(target)
    if not seen or seen != expected:
        raise ValueError(f"Check coverage inputs for {directory}: {expected - seen}")
    tree.write(path, encoding="utf-8", xml_declaration=True)
    numbers = []
    for kind in ("lines", "branches"):
        covered = int(root.attrib[f"{kind}-covered"])
        total = int(root.attrib[f"{kind}-valid"])
        if not total:
            raise ValueError(f"Missing {kind} data in {path}")
        numbers.append(f"{covered}/{total} ({covered/total:.2%})")
    return " | ".join(numbers)


if __name__ == "__main__":
    report = [
        "## Coverage",
        "",
        "Source | Lines | Branches",
        "--- | --- | ---",
        "Python | " + normalize("build/python.xml", "src/pygmssl", ".py"),
        "C bindings | " + normalize("build/native.xml", "native", ".c"),
    ]
    summary = "\n".join(report)
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            print(summary, file=stream)
