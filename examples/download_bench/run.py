# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from Kitsunebi with sibling KitsuLAN and kitsunebi-core checkouts."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--stream", action="store_true")
stream = parser.parse_args().stream
here = Path(__file__).resolve().parent
root = here.parents[1]
projects = Path(os.environ.get("PROJECTS", root.parent)).resolve()
core = Path(os.environ.get("CORE_DIR", projects / "kitsunebi-core")).resolve()
client = projects / "KitsuLAN/clients/core/src/download.rs"
env = {k: v for k, v in os.environ.items() if not k.startswith("KITSUNEBI_")}
env["MIX_ENV"] = "test"
with tempfile.TemporaryDirectory(prefix="k44-") as work:
    path = Path(work)
    (path/"Cargo.lock").write_bytes((core/"http/Cargo.lock").read_bytes())
    if not stream:
        (path/"download.rs").write_bytes(client.read_bytes())
    (path/"main.rs").write_bytes((here/("stream.rs" if stream else "main.rs")).read_bytes())
    # Isolate the effect of the request size without changing the installed SDK.
    control = path/"control"
    shutil.copytree(core/"http/src", control/"src")
    manifest = (core/"http/Cargo.toml").read_text().split("[workspace]")[0]
    manifest = manifest.replace('name = "kitsunebi-http"', 'name = "sdk-control"')
    manifest = manifest.replace('path = ".."', f'path = {json.dumps(str(core))}')
    (control/"Cargo.toml").write_text(manifest)
    source = control/"src/download.rs"
    block = "const BLOCK: u64 = 1024 * 1024;"
    if source.read_text().count(block) != 1:
        raise RuntimeError("SDK block size changed, review control")
    source.write_text(source.read_text().replace(block, "const BLOCK: u64 = 4 * 1024 * 1024;"))
    (path/"Cargo.toml").write_text(f"""
[package]
name = "download-bench"
version = "0.1.0"
edition = "2024"
[[bin]]
name = "download-bench"
path = {json.dumps(str(path/"main.rs"))}
[dependencies]
libc = "0.2"
sdk-control = {{ path = "control" }}
kitsunebi-http = {{ path = {json.dumps(str(core/"http"))} }}
kitsunebi-core = {{ path = {json.dumps(str(core))} }}
blake3 = "1.8"
tempfile = "3"
ureq = {{ version = "3.4", default-features = false, features = ["rustls"] }}
""")
    env["CARGO_TARGET_DIR"] = str(Path(env.get("CARGO_TARGET_DIR", path/"target")).resolve())
    subprocess.run(["cargo", "test", "--release", "--quiet"], env=env, cwd=path, check=True)
    subprocess.run(["cargo", "build", "--release", "--quiet"], env=env, cwd=path, check=True)
    subprocess.run(["mix", "run", "--no-start", str(here/"server.exs"),
                    str(Path(env["CARGO_TARGET_DIR"])/"release/download-bench"), work, "stream" if stream else "scheduler"],
                   env=env, cwd=root, check=True, timeout=300)
