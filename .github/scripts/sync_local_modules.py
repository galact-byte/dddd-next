"""Synchronize and check the five locally patched Go modules."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

# name: (module path, major version, license, representative source, patch strip depth)
MODULES = {
    "httpx": ("github.com/projectdiscovery/httpx", 1, "LICENSE.md", "runner/runner.go", 1),
    "fingerprintx": ("github.com/praetorian-inc/fingerprintx", 1, "LICENSE", "pkg/scan/scan_api.go", 3),
    "nuclei": ("github.com/projectdiscovery/nuclei/v3", 3, "LICENSE.md", "lib/sdk.go", 3),
    "gokrb5": ("github.com/jcmturner/gokrb5/v8", 8, "LICENSE", "client/client.go", 3),
    "retryabledns": ("github.com/projectdiscovery/retryabledns", 1, "LICENSE.md", "client.go", 3),
}
WINDOWS = os.name == "nt"


def record_path(repo, name):
    return repo / "third_party" / f"{name}-upstream.json"


def patch_path(repo, name):
    suffix = "ratelimiter" if name == "httpx" else "controlled-network"
    return repo / "third_party" / f"{name}-{suffix}.patch"


def apply_patch(repo, source, name, *options):
    # Patch files in old Windows checkouts can still be CRLF until re-checkout.
    patch = patch_path(repo, name).read_bytes().replace(b"\r\n", b"\n")
    environment = dict(os.environ, GIT_CEILING_DIRECTORIES=str(source.parent.resolve()))
    return subprocess.run(["git", "apply", f"-p{MODULES[name][4]}", *options, "-"],
                          input=patch, cwd=source, env=environment, capture_output=True, timeout=30)


def retry_windows(operation):
    for attempt in range(5):
        try:
            return operation()
        except PermissionError:
            if not WINDOWS or attempt == 4:
                raise
            time.sleep(0.02 * (attempt + 1))


def move_directory(source, target):
    source.chmod(stat.S_IMODE(source.stat().st_mode) | stat.S_IWUSR)
    retry_windows(lambda: source.rename(target))


def make_writable(root):
    for directory, _, files in os.walk(root):
        Path(directory).chmod(0o755)
        for name in files:
            path = Path(directory) / name
            path.chmod(stat.S_IMODE(path.stat().st_mode) | stat.S_IWUSR)


def version_tuple(version, name="httpx"):
    major = MODULES[name][1]
    if not re.fullmatch(rf"v{major}\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version):
        raise ValueError(f"unsupported {name} release: {version!r}")
    return tuple(map(int, version[1:].split(".")))


def required_version(repo, name="httpx"):
    module = MODULES[name][0]
    matches = re.findall(r"^\s*(?:require\s+)?" + re.escape(module) + r"\s+(\S+)",
                         (repo / "go.mod").read_text(encoding="utf-8"), re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"go.mod must require exactly one {name} version")
    version_tuple(matches[0], name)
    return matches[0]


def source_record(repo, name="httpx"):
    record = json.loads(record_path(repo, name).read_text(encoding="utf-8"))
    if record.get("module") != MODULES[name][0]:
        raise ValueError(f"unexpected {name} source module")
    version_tuple(record["version"], name)
    if not re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", record.get("sum", "")):
        raise ValueError(f"invalid {name} module checksum")
    return record


def check_version(repo, name="httpx"):
    if required_version(repo, name) != source_record(repo, name)["version"]:
        raise ValueError(f"{name} source version differs from go.mod; synchronize source before merging")


def check_identity(source, name):
    module, _, license_file, entry, _ = MODULES[name]
    manifest = (source / "go.mod").read_text(encoding="utf-8")
    if not re.search(r"^module\s+" + re.escape(module) + r"\s*$", manifest, re.MULTILINE):
        raise ValueError(f"source is not the {name} module")
    if not (source / license_file).is_file() or not (source / entry).is_file():
        raise ValueError(f"incomplete {name} module source or license")


def check_source(repo, name):
    check_version(repo, name)
    module = MODULES[name][0]
    manifest = (repo / "go.mod").read_text(encoding="utf-8")
    if not re.search(r"^\s*(?:replace\s+)?" + re.escape(module) +
                     rf"\s+=>\s+\./third_party/{name}\s*(?://[^\n]*)?$", manifest, re.MULTILINE):
        raise ValueError(f"{name} local replace is missing or unexpected")
    source = repo / "third_party" / name
    check_identity(source, name)
    result = apply_patch(repo, source, name, "--reverse", "--check")
    if result.returncode:
        raise ValueError(f"{name} patch does not match local source: " + result.stderr.decode(errors="replace"))


def sync_module(repo, source, version, checksum, name="httpx"):
    requested = version_tuple(version, name)
    record = source_record(repo, name)
    if required_version(repo, name) != version:
        raise ValueError(f"requested {name} version differs from go.mod")
    if requested < version_tuple(record["version"], name):
        raise ValueError(f"{name} source downgrade requires manual review")
    if version == record["version"]:
        return False
    if not re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", checksum):
        raise ValueError(f"invalid {name} module checksum")
    check_identity(source, name)
    if any(path.is_symlink() for path in source.rglob("*")):
        raise ValueError(f"unexpected symlink in {name} module source")

    target = repo / "third_party" / name
    # Prepare and validate on the same filesystem before replacing any tracked source.
    temp = Path(tempfile.mkdtemp(prefix=f".{name}-sync-", dir=target.parent))
    preserve_previous = False
    try:
        staging = temp / "source"
        shutil.copytree(source, staging)
        # Go's module cache is read-only; the working copy must support patching and tidy.
        make_writable(staging)
        result = apply_patch(repo, staging, name, "--check")
        if result.returncode == 0:
            result = apply_patch(repo, staging, name)
            if result.returncode:
                raise ValueError(f"{name} patch failed: " + result.stderr.decode(errors="replace"))
        elif apply_patch(repo, staging, name, "--reverse", "--check").returncode:
            raise ValueError(f"{name} patch conflicts with upstream; manual review required: " + result.stderr.decode(errors="replace"))

        pending = temp / "upstream.json"
        pending.write_text(json.dumps({"module": MODULES[name][0], "version": version, "sum": checksum},
                                      indent=2) + "\n", encoding="utf-8")
        saved_record = temp / "previous.json"
        record_file = record_path(repo, name)
        shutil.copy2(record_file, saved_record)
        previous = temp / "previous"
        os.replace(pending, record_file)
        try:
            move_directory(target, previous)
            move_directory(staging, target)
        except OSError:
            try:
                if previous.exists():
                    move_directory(previous, target)
            except OSError as error:
                preserve_previous = True
                raise OSError(f"{name} restore failed; previous source preserved at {previous}") from error
            finally:
                try:
                    os.replace(saved_record, record_file)
                except OSError as error:
                    preserve_previous = True
                    raise OSError(f"{name} metadata restore failed; original record preserved at {saved_record}") from error
            raise
    finally:
        if not preserve_previous:
            make_writable(temp)
            retry_windows(lambda: shutil.rmtree(temp))
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--module", choices=["all", *MODULES], default="all")
    parser.add_argument("--check", action="store_true", help="check versions, identities, licenses, local replacements and patches")
    args = parser.parse_args()
    repo = args.repo.resolve()
    for name in MODULES if args.module == "all" else [args.module]:
        if args.check:
            check_source(repo, name)
            print(f"{name}: version, source identity, license, replace and patch match")
            continue
        version = required_version(repo, name)
        if version != source_record(repo, name)["version"]:
            result = subprocess.run(["go", "mod", "download", "-json", f"{MODULES[name][0]}@{version}"],
                                    cwd=repo, text=True, capture_output=True, timeout=180)
            if result.returncode:
                raise ValueError(f"{name} module download failed: " + (result.stderr or result.stdout))
            module = json.loads(result.stdout)
            if module.get("Path") != MODULES[name][0] or module.get("Version") != version:
                raise ValueError(f"downloaded module does not match the requested {name} release")
            sync_module(repo, Path(module["Dir"]), version, module["Sum"], name)
        check_source(repo, name)
        print(f"{name}: source synchronized to {version}; patch retained")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error))
