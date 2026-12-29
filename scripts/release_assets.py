"""Build release notes and a deterministic CycloneDX 1.6 inventory with Python 3.11+."""

import json
from pathlib import Path
import subprocess
import tomllib
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "target" / "release-assets"


def cargo(command, *args):
    return subprocess.check_output(
        ["cargo", command, "--locked", "--all-features", *args],
        cwd=ROOT, encoding="utf-8",
    )


def package_id(package):
    return package["name"], package["version"]


def purl(key):
    name, version = key
    return f"pkg:cargo/{name}@{quote(version, safe='')}"


def active_graph(root):
    # Cargo.lock and cargo metadata also include inactive optional dependencies.
    # Use the resolved normal/build edges for every target, excluding test tools.
    tree = cargo("tree", "--target", "all", "--edges", "normal,build",
                 "--prefix", "depth", "--format", " {p}", "--color", "never")
    stack = []
    graph = {}
    for line in tree.splitlines():
        depth, name, version, *_ = line.split()
        depth = int(depth)
        key = (name, version.removeprefix("v"))
        if depth > len(stack) or (depth == 0 and key != root):
            raise ValueError(f"Unexpected cargo tree row: {line}")
        del stack[depth:]
        if stack:
            graph[stack[-1]].add(key)
        graph.setdefault(key, set())
        stack.append(key)
    if not graph.get(root):
        raise ValueError("Empty dependency graph")
    return graph


def inventory(root):
    graph = active_graph(root)
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    checksums = {package_id(p): p["checksum"] for p in lock["package"] if "checksum" in p}
    packages = json.loads(cargo("metadata", "--format-version", "1"))["packages"]
    licenses = {package_id(p): p["license"] for p in packages}

    def component(key):
        item = {
            "type": "library", "name": key[0], "version": key[1],
            "bom-ref": purl(key), "purl": purl(key),
        }
        if licenses[key]:
            # Older Cargo manifests use '/' for the SPDX OR operator.
            item["licenses"] = [{"expression": licenses[key].replace("/", " OR ")}]
        if key != root:
            item["hashes"] = [{"alg": "SHA-256", "content": checksums[key]}]
        return item

    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": component(root),
            "properties": [
                {"name": "quantaegis:cargo:features", "value": "all"},
                {"name": "quantaegis:cargo:targets", "value": "all"},
                {"name": "quantaegis:cargo:edges", "value": "normal,build"},
            ],
        },
        "components": [component(key) for key in sorted(graph) if key != root],
        "dependencies": [
            {"ref": purl(key), "dependsOn": sorted(map(purl, graph[key]))}
            for key in sorted(graph)
        ],
    }


if __name__ == "__main__":
    package = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["package"]
    name, version = package_id(package)
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heading, _, body = changelog.partition("\n## [")[2].partition("\n")
    notes = body.partition("\n## [")[0].strip()
    if not heading.startswith(f"{version}]") or not notes:
        raise SystemExit(f"Expected release notes for {version} at the top of CHANGELOG.md")
    bom = inventory((name, version))
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "notes.md").write_text(notes + "\n", encoding="utf-8", newline="\n")
    target = OUTPUT / f"{name}-{version}.cdx.json"
    target.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote release notes and {target.name} with {len(bom['components'])} dependencies.")
