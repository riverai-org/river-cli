#!/usr/bin/env python3
"""Render Homebrew Formula/river.rb deterministically from SHA256SUMS."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_REPO = "riverai-org/river-cli"
REQUIRED_TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
)

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")


def normalize_version(raw: str) -> str:
    version = raw.removeprefix("v")
    if not SEMVER_RE.fullmatch(version) or ".." in version:
        raise ValueError(f"invalid version {raw!r}: expected semver X.Y.Z")
    return version


def validate_repo(repo: str) -> str:
    if not REPO_RE.fullmatch(repo) or ".." in repo:
        raise ValueError(f"invalid repo {repo!r}: expected owner/name")
    return repo


def parse_checksums(path: Path, version: str) -> dict[str, str]:
    expected_files = {
        f"river-v{version}-{target}.tar.gz": target for target in REQUIRED_TARGETS
    }
    checksums: dict[str, str] = {}

    for lineno, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"{path}:{lineno}: malformed checksum line: {raw_line!r}")
        digest, filename = parts
        filename = filename.lstrip().removeprefix("*")
        if not SHA256_RE.fullmatch(digest):
            raise ValueError(
                f"{path}:{lineno}: invalid SHA-256 digest {digest!r} for {filename!r}"
            )
        target = expected_files.get(filename)
        if target is None:
            continue
        if target in checksums:
            raise ValueError(
                f"{path}:{lineno}: duplicate checksum entry for {filename!r}"
            )
        checksums[target] = digest.lower()

    missing = [target for target in REQUIRED_TARGETS if target not in checksums]
    if missing:
        raise ValueError(
            f"{path}: missing required target checksums: {', '.join(missing)}"
        )

    return checksums


def render_formula(version: str, checksums: dict[str, str], repo: str) -> str:
    tag = f"v{version}"
    base_url = f"https://github.com/{repo}/releases/download/{tag}"

    def asset_url(target: str) -> str:
        return f"{base_url}/river-{tag}-{target}.tar.gz"

    return (
        "class River < Formula\n"
        '  desc "Agent-first CLI for the River Console control plane"\n'
        f'  homepage "https://github.com/{repo}"\n'
        f'  version "{version}"\n'
        '  license "Apache-2.0"\n'
        "\n"
        "  on_macos do\n"
        "    on_arm do\n"
        f'      url "{asset_url("aarch64-apple-darwin")}"\n'
        f'      sha256 "{checksums["aarch64-apple-darwin"]}"\n'
        "    end\n"
        "\n"
        "    on_intel do\n"
        f'      url "{asset_url("x86_64-apple-darwin")}"\n'
        f'      sha256 "{checksums["x86_64-apple-darwin"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  on_linux do\n"
        "    on_arm do\n"
        f'      url "{asset_url("aarch64-unknown-linux-gnu")}"\n'
        f'      sha256 "{checksums["aarch64-unknown-linux-gnu"]}"\n'
        "    end\n"
        "\n"
        "    on_intel do\n"
        f'      url "{asset_url("x86_64-unknown-linux-gnu")}"\n'
        f'      sha256 "{checksums["x86_64-unknown-linux-gnu"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  def install\n"
        '    bin.install "river"\n'
        '    generate_completions_from_executable(bin/"river", "completions")\n'
        "  end\n"
        "\n"
        "  test do\n"
        '    assert_match version.to_s, shell_output("#{bin}/river --version")\n'
        "  end\n"
        "end\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render Homebrew Formula/river.rb from a release SHA256SUMS file."
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Release version (X.Y.Z or vX.Y.Z).",
    )
    parser.add_argument(
        "--checksums",
        required=True,
        type=Path,
        help="Path to the release SHA256SUMS file.",
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_REPO,
        help=f"GitHub repository in owner/name form (default: {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output path for Formula/river.rb (writes to stdout if omitted).",
    )
    args = parser.parse_args(argv)

    try:
        version = normalize_version(args.version)
        repo = validate_repo(args.repo)
        checksums = parse_checksums(args.checksums, version)
        formula = render_formula(version, checksums, repo)
    except (OSError, ValueError) as exc:
        print(f"render-homebrew-formula: {exc}", file=sys.stderr)
        return 1

    if args.out is None:
        sys.stdout.write(formula)
    else:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(formula, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
