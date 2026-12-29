"""Run the README as a downstream crate using only its documented dependencies."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
PACKAGE = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["package"]


def check(dependencies, markdown):
    crate = PACKAGE["name"]
    requirement = tomllib.loads(dependencies)["dependencies"][crate]
    version = requirement if isinstance(requirement, str) else requirement["version"]
    if version != PACKAGE["version"]:
        raise SystemExit("README must specify the current release")
    # Force this checkout even if a newer compatible patch is published.
    dependencies = dependencies.replace(f'"{version}"', f'"={version}"', 1)
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as temp:
        project = Path(temp)
        (project / "Cargo.toml").write_text(
            f"""[workspace]
[package]
name = "readme-consumer"
version = "0.0.0"
edition = "2024"
rust-version = "{PACKAGE['rust-version']}"
publish = false
[lib]
path = "lib.rs"
{dependencies}
[patch.crates-io]
{crate} = {{ path = "../.." }}
""",
            encoding="utf-8",
        )
        (project / "lib.rs").write_text('#![doc = include_str!("guide.md")]\n', encoding="utf-8")
        (project / "guide.md").write_text(markdown, encoding="utf-8")
        subprocess.run(
            ["cargo", "test", "--doc"],
            cwd=project,
            env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "target" / "readme")},
            check=True,
        )


if __name__ == "__main__":
    default, migration = re.findall(r"^```toml\n(.*?)^```", README, re.M | re.S)
    basic, section, opt_in = README.partition("### Opt-In Migration Policy")
    if not section or "```rust" not in basic or "```rust" not in opt_in:
        raise SystemExit("Missing default or migration examples in README")
    check(default, basic)
    check(re.sub(r"^quantaegis-rustls = .*", migration, default, flags=re.M), README)
