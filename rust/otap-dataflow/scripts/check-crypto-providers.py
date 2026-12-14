#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Usage from the Rust workspace (Python 3.7+, standard library only):
#   Linux:   python3 scripts/check-crypto-providers.py [provider]
#   Windows: py -3 scripts/check-crypto-providers.py [provider]
#
# Run without arguments to check every provider supported by the native Rust
# target, or pass one feature (e.g. crypto-default). Use --help for the list.
# Each package is built separately so Cargo cannot unify features across cases.
# Its normal dependency tree must contain exactly the selected backend's marker
# crates. For crypto-default, expect SymCrypt on Windows and AWS-LC elsewhere.
#
# Edit BACKENDS, PACKAGES and target_backends() below to change the matrix.
# Exit codes: 0 all checks passed, 1 tool or graph failure, 2 invalid arguments.

from __future__ import annotations

import argparse
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Backend:
    markers: tuple[str, ...]
    host_os: str | None = None


@dataclass(frozen=True)
class Package:
    name: str
    target: tuple[str, ...] = ("--lib",)
    extra_features: tuple[str, ...] = ()


BACKENDS = {
    "crypto-ring": Backend(("ring",)),
    "crypto-aws-lc": Backend(("aws-lc-rs", "aws-lc-sys")),
    "crypto-openssl": Backend(
        ("rustls-openssl", "openssl", "openssl-sys"), host_os="linux"
    ),
    "crypto-symcrypt": Backend(
        ("rustls-symcrypt", "symcrypt", "symcrypt-sys"), host_os="windows"
    ),
}
PACKAGES = (
    Package("otel-arrow-dfe", target=("--bin", "df_engine")),
    Package("otel-arrow-dfe-ctl", target=("--bin", "dfctl")),
    Package("otel-arrow-dfe-admin-api", extra_features=("http-client",)),
    Package("otel-arrow-dfe-otap"),
    Package(
        "otel-arrow-dfe-contrib-extensions", extra_features=("oauth2-client-auth",)
    ),
    Package("otel-arrow-dfe-validation"),
)


def native_target() -> str:
    version = subprocess.check_output(
        ["rustc", "-vV"], cwd=WORKSPACE, encoding="utf-8"
    )
    for line in version.splitlines():
        if line.startswith("host: "):
            return line.split(":", 1)[1].strip()
    return ""


def target_backends(host: str) -> dict[str, Backend]:
    cfg = subprocess.check_output(
        ["rustc", "--print", "cfg", "--target", host], cwd=WORKSPACE, encoding="utf-8"
    ).splitlines()
    # Match Cargo's cfg(windows) and cfg(not(windows)) dependency sections.
    default = "crypto-symcrypt" if "windows" in cfg else "crypto-aws-lc"
    providers = {"crypto-default": BACKENDS[default]}
    for name, backend in BACKENDS.items():
        if backend.host_os is None or f'target_os="{backend.host_os}"' in cfg:
            providers[name] = backend
    return providers


def graph_markers(output: str) -> list[str]:
    # Match whole crate names, including markers for non-native backends.
    names = {line.split()[0] for line in output.splitlines() if line.strip()}
    return [
        marker
        for backend in BACKENDS.values()
        for marker in backend.markers
        if marker in names
    ]


def check_case(package: Package, provider: str, host: str, backend: Backend) -> bool:
    features = ",".join((provider, *package.extra_features))
    args = [
        "--locked", "--target", host, "-p", package.name,
        "--no-default-features", "--features", features,
    ]
    build = ["cargo", "build", *args, *package.target]
    tree = [
        "cargo", "tree", *args, "--edges", "normal", "--prefix", "none",
        "--format", "{p}", "--color", "never",
    ]
    print(f"\n[{package.name} | {features} | {host}]")
    print(*build, flush=True)
    try:
        subprocess.run(build, cwd=WORKSPACE, check=True)
        output = subprocess.check_output(tree, cwd=WORKSPACE, encoding="utf-8")
    except subprocess.CalledProcessError as exc:
        reason = f"cargo {exc.cmd[1]} failed"
    except OSError as exc:
        reason = str(exc)
    else:
        expected = backend.markers
        actual = graph_markers(output)
        if set(actual) == set(expected):
            print(f"PASS: {package.name} / {provider} [{' '.join(actual)}]")
            return True
        print(
            "  Trace an unexpected crate: cargo tree", *args,
            "--edges normal --invert <crate>", file=sys.stderr,
        )
        reason = (
            f"Graph mismatch: expected [{' '.join(expected)}], found [{' '.join(actual)}]"
        )

    print(f"FAIL: {package.name} / {provider}: {reason}", file=sys.stderr)
    print("Reproduce from the Rust workspace:", file=sys.stderr)
    print(*build)
    # Quote Cargo's format string so the command also works in PowerShell.
    print(" ".join(tree).replace("{p}", '"{p}"'))
    return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Build and check each package separately. "
            "With no argument, run the native provider matrix."
        )
    )
    parser.add_argument(
        "provider", nargs="?", help="One of: " + ", ".join(("crypto-default", *BACKENDS))
    )
    args = parser.parse_args()
    try:
        host = native_target()
        if not host:
            print("Cannot determine the native Rust target", file=sys.stderr)
            return 1
        providers = target_backends(host)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"Cannot determine the native Rust target: {exc}", file=sys.stderr)
        return 1

    if args.provider is not None:
        if args.provider not in providers:
            print(
                f"Unsupported provider '{args.provider}' for {host}. "
                f"Choose: {' '.join(providers)}",
                file=sys.stderr,
            )
            return 2
        providers = {args.provider: providers[args.provider]}

    total = 0
    for provider, backend in providers.items():
        for package in PACKAGES:
            if not check_case(package, provider, host, backend):
                return 1
            total += 1
    print(f"\n{total}/{total} package/provider cases passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
