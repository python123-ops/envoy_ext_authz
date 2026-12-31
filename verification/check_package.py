"""Build the README consumer against a freshly packaged SDK, then call it via Envoy."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from run import HEADERS, Upstream, business_upstream, envoy_command, running, verify_request


ROOT = Path(__file__).resolve().parents[1]


def build_consumer(work, frozen):
    opts = ["--frozen"] if frozen else []
    subprocess.run(["moon", "package", "--target-dir", work / "package", *opts], cwd=ROOT, check=True)
    archive, = (work / "package/publish").glob("*.zip")
    sdk = work / "sdk"
    with zipfile.ZipFile(archive) as package:
        for name in package.namelist():
            if name.endswith((".pyc", ".json")) or "__pycache__" in Path(name).parts:
                raise AssertionError(f"unexpected file in SDK package: {name}")
        package.extractall(sdk)
    for name in ("moon.mod", "LICENSE", "README.md", "GUIDE.md", "verification/envoy.yaml"):
        if (sdk / name).read_bytes() != (ROOT / name).read_bytes():
            raise AssertionError(f"packaged {name} differs from source")
    readme = (sdk / "README.md").read_text()
    for doc in (readme, (sdk / "GUIDE.md").read_text()):
        for path in re.findall(r"\]\((?!https?://|#)([^)]+)\)", doc):
            if not (sdk / path.split("#")[0]).is_file():
                raise AssertionError(f"broken documentation link in SDK package: {path}")
    orders = work / "orders"
    orders.mkdir()
    for name in ("moon.mod", "moon.pkg", "main.mbt"):
        heading = re.escape(f"### `orders/{name}`")
        snippet, = re.findall(rf"^{heading}\n\n```moonbit\n(.*?)^```$", readme, re.M | re.S)
        (orders / name).write_text(snippet)
    manifest = (sdk / "moon.mod").read_text()
    version = re.search(r'^version = "([^"]+)"', manifest, re.M)[1]
    if f'"python123-ops/envoy_ext_authz@{version}"' not in (orders / "moon.mod").read_text():
        raise AssertionError("README dependency differs from packaged version")
    subprocess.run(["moon", "work", "init", "sdk", "orders"], cwd=work, check=True)
    if frozen:
        # Reuse only downloaded third-party dependencies when working offline.
        (work / ".mooncakes").symlink_to(ROOT / ".mooncakes", target_is_directory=True)
    result = subprocess.check_output(
        ["moon", "-C", "orders", "run", ".", "--target", "native", "--build-only", "--deny-warn", *opts],
        cwd=work, text=True,
    )
    binary, = json.loads(result)["artifacts_path"]
    return archive, Path(binary).resolve(strict=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--envoy", default="envoy")
    parser.add_argument("--frozen", action="store_true", help="reuse installed dependencies")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--archive-dir", type=Path, help="keep the tested ZIP after all checks pass")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="orders-consumer-") as tmp:
        work = Path(tmp)
        archive, binary = build_consumer(work, args.frozen)
        gateway = envoy_command(args) + [str(work / "sdk/verification/envoy.yaml")]
        with business_upstream(19002, Upstream) as upstream, \
                running([str(binary)], work / "orders.log", 19001), \
                running(gateway, work / "envoy.log", 19000):
            cases = [
                verify_request(upstream, "verified reader", 200, user="alice",
                               headers={**HEADERS, "x-authenticated-user": "bob"}, upstream_authorization=False),
                verify_request(upstream, "other tenant", 403, path="/tenants/other/orders/1"),
                verify_request(upstream, "missing credential", 401, headers={}),
            ]
            if upstream.requests != 1:
                raise AssertionError("expected exactly one order request")
        report = {"archive": archive.name, "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                  "archive_bytes": archive.stat().st_size, "cases": cases}
        if args.archive_dir:
            args.archive_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(archive, args.archive_dir / archive.name)
        if args.output:
            args.output.write_text(json.dumps(report) + "\n")
        print(json.dumps(report))


if __name__ == "__main__":
    main()
