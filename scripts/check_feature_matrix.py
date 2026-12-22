#!/usr/bin/env python3
"""Compile published feature profiles as independent downstream consumers.

Each manifest has one path dependency, so workspace dev dependencies and Cargo's
feature unification cannot make a broken standalone feature look healthy.

On the host it also proves the keri-events construction seal: a downstream
consumer without `test-utils` cannot name any unchecked constructor.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent
PROFILES = (
    ("cesr-rs", "", "empty"),
    ("cesr-rs", "", "default"),
    ("cesr-rs", "b64", "b64"),
    ("cesr-rs", "core", "core"),
    ("cesr-rs", "crypto", "crypto"),
    ("cesr-rs", "std,core", "std-core"),
    ("cesr-stream", "alloc", "alloc"),
    ("cesr-stream", "", "default"),
    ("keri-events", "alloc", "alloc"),
    ("keri-events", "", "default"),
    ("keri-codec", "alloc", "alloc"),
    ("keri-codec", "", "default"),
    ("keri-rs", "", "core"),
    ("keri-rs", "", "default"),
    ("keri-rs", "wire", "wire"),
    ("keri-rs", "std,wire", "std-wire"),
    ("keri-rs", "credential-verification", "credential"),
)


# Unchecked constructors that exist only behind keri-events `test-utils`: each
# probe must fail to compile without the feature (E0599) and compile with it.
SEALED_CONSTRUCTORS = (
    "InceptionEvent",
    "RotationEvent",
    "DelegatedInceptionEvent",
    "DelegatedRotationEvent",
    "RegistryInception",
    "RegistryRotation",
    "BackedIssue",
    "BackedRevoke",
    "BlindedStateUpdate",
    "StateUpdate",
)
# Types with no unchecked constructor under any feature: their every law is
# enforced by `new` or by the type itself, so the probe fails either way.
ABSENT_CONSTRUCTORS = (
    "InteractionEvent",
    "Issue",
    "Revoke",
    "Acdc",
    "OpaqueSeal",
    "SadBlock",
    "BlindableRegistryInception",
    "TransactionState",
)


def crate_path(package):
    directory = {"cesr-rs": "cesr", "keri-rs": "keri"}.get(package, package)
    return ROOT / "crates" / directory


def check_resolution(project, package, label, features):
    command = [
        "cargo", "metadata", "--offline", "--format-version", "1",
        "--manifest-path", str(project / "Cargo.toml"),
    ]
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        print(result.stderr, file=sys.stderr)
        return False
    metadata = json.loads(result.stdout)
    names = {item["id"]: item["name"] for item in metadata["packages"]}
    resolved = {
        names[node["id"]]: set(node["features"])
        for node in metadata["resolve"]["nodes"]
        if names[node["id"]] in {"cesr-rs", "cesr-stream", "keri-events", "keri-codec", "keri-rs"}
    }
    errors = []
    for sealed in ("cesr-rs", "keri-events"):
        if "test-utils" in resolved.get(sealed, set()):
            errors.append(f"production consumer enabled {sealed}/test-utils")
    if package == "keri-rs" and label in {"core", "default"}:
        if "keri-codec" in resolved:
            errors.append("core-only keri-rs pulled wire codec")
    if package == "cesr-rs" and label == "b64":
        if resolved["cesr-rs"] & {"core", "crypto"}:
            errors.append("b64-only cesr-rs pulled core or crypto")
    if package == "cesr-stream" and label == "alloc":
        if "crypto" in resolved.get("cesr-rs", set()):
            errors.append("alloc-only cesr-stream pulled crypto")
    if label != "default" and "std" not in features.split(",") and "credential-verification" not in features.split(","):
        for dependency, enabled in resolved.items():
            if "std" in enabled:
                errors.append(f"{dependency} enabled std in a no-std profile")
    if errors:
        print("; ".join(errors), file=sys.stderr, flush=True)
    return not errors


def check_profile(directory, package, features, label, target):
    project = directory / f"{package}-{label}"
    (project / "src").mkdir(parents=True)
    (project / "src" / "lib.rs").write_text("pub use subject::*;\n")
    selected = ", ".join(f'"{feature}"' for feature in features.split(",") if feature)
    defaults = "true" if label == "default" else "false"
    (project / "Cargo.toml").write_text(
        f'[package]\nname = "matrix-{package}-{label}"\nversion = "0.0.0"\n'
        f'edition = "2024"\n[dependencies]\n'
        f'subject = {{ package = "{package}", path = "{crate_path(package)}", '
        f'default-features = {defaults}, features = [{selected}] }}\n'
    )
    command = ["cargo", "check", "--offline", "--manifest-path", str(project / "Cargo.toml")]
    if target:
        command.extend(("--target", target))
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    resolution_ok = check_resolution(project, package, label, features)
    status = "PASS" if result.returncode == 0 and resolution_ok else "FAIL"
    print(f"{package:12} {label:20} {target or 'host':26} {status}", flush=True)
    if result.returncode:
        print("\n".join(result.stderr.splitlines()[-24:]), file=sys.stderr, flush=True)
    return result.returncode == 0 and resolution_ok


def probe_constructor(directory, type_name, features):
    label = "test-utils" if features else "production"
    project = directory / f"seal-{type_name}-{label}"
    (project / "src").mkdir(parents=True)
    (project / "src" / "lib.rs").write_text(
        f"pub fn probe() {{\n    let _ = keri_events::{type_name}::new_unchecked;\n}}\n"
    )
    selected = ", ".join(f'"{feature}"' for feature in features)
    (project / "Cargo.toml").write_text(
        f'[package]\nname = "seal-{type_name.lower()}-{label}"\nversion = "0.0.0"\n'
        f'edition = "2024"\n[dependencies]\n'
        f'keri-events = {{ path = "{crate_path("keri-events")}", features = [{selected}] }}\n'
    )
    command = ["cargo", "check", "--offline", "--manifest-path", str(project / "Cargo.toml")]
    return subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)


def unresolved_constructor(result, type_name):
    return (
        result.returncode != 0
        and "error[E0599]" in result.stderr
        and "new_unchecked" in result.stderr
        and type_name in result.stderr
    )


def check_seal(directory):
    results = []
    for type_name in SEALED_CONSTRUCTORS + ABSENT_CONSTRUCTORS:
        production = probe_constructor(directory, type_name, ())
        sealed = unresolved_constructor(production, type_name)
        forging = probe_constructor(directory, type_name, ("test-utils",))
        if type_name in SEALED_CONSTRUCTORS:
            control = forging.returncode == 0
            kind = "sealed"
        else:
            control = unresolved_constructor(forging, type_name)
            kind = "absent"
        ok = sealed and control
        print(f"keri-events  seal:{type_name:24} {kind:26} {'PASS' if ok else 'FAIL'}", flush=True)
        if not ok:
            for result in (production, forging):
                print("\n".join(result.stderr.splitlines()[-12:]), file=sys.stderr, flush=True)
        results.append(ok)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", help="Cargo target triple; default is the host")
    args = parser.parse_args()
    packages = {package for package, _, label in PROFILES if label == "default"}
    unique_profiles = {(package, label) for package, _, label in PROFILES}
    if len(PROFILES) != 17 or len(unique_profiles) != 17 or len(packages) != 5:
        raise SystemExit("expected 17 unique profiles and one default for each of five crates")
    os.environ.setdefault("CARGO_TARGET_DIR", str(ROOT / "target" / "feature-matrix"))
    with tempfile.TemporaryDirectory(prefix="cesr-feature-matrix-") as temp:
        directory = Path(temp)
        results = [
            check_profile(directory, package, features, label, args.target)
            for package, features, label in PROFILES
        ]
        if not args.target:
            results.extend(check_seal(directory))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
