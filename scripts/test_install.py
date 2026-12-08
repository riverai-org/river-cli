#!/usr/bin/env python3
"""Hermetic tests for install.sh, publish-release.sh, and render-homebrew-formula.py."""

from __future__ import annotations

import hashlib
import io
import os
import platform
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
CLI_ROOT = SCRIPTS_DIR.parent
INSTALL_SH = CLI_ROOT / "install.sh"
PUBLISH_RELEASE_SH = SCRIPTS_DIR / "publish-release.sh"
RENDER_FORMULA = SCRIPTS_DIR / "render-homebrew-formula.py"

ALL_TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
)


def host_target() -> str:
    system = platform.system()
    machine = platform.machine()
    if system == "Linux":
        os_part = "unknown-linux-gnu"
    elif system == "Darwin":
        os_part = "apple-darwin"
    else:
        raise unittest.SkipTest(f"Unsupported test host OS: {system}")

    if machine in ("x86_64", "amd64", "AMD64"):
        arch_part = "x86_64"
    elif machine in ("aarch64", "arm64"):
        arch_part = "aarch64"
    else:
        raise unittest.SkipTest(f"Unsupported test host arch: {machine}")

    return f"{arch_part}-{os_part}"


def make_tarball(
    entries: list[tuple[str, bytes, int, int]],
    link_entries: list[tuple[str, str, int]] | None = None,
) -> bytes:
    """Build a gzipped tar archive in memory.

    entries: list of (arcname, data, mode, tar_type)
    link_entries: optional list of (arcname, linkname, tar_type)
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, mode, tar_type in entries:
            info = tarfile.TarInfo(name=name)
            info.type = tar_type
            info.mode = mode
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for name, linkname, tar_type in link_entries or []:
            info = tarfile.TarInfo(name=name)
            info.type = tar_type
            info.linkname = linkname
            info.mode = 0o777
            tf.addfile(info)
    return buf.getvalue()


def make_release_tarball(version: str) -> bytes:
    script = f'#!/bin/sh\nprintf "river {version}\\n"\n'.encode()
    return make_tarball(
        [
            ("river", script, 0o755, tarfile.REGTYPE),
            ("LICENSE", b"Apache License 2.0\n", 0o644, tarfile.REGTYPE),
            ("README.md", b"# River CLI\n", 0o644, tarfile.REGTYPE),
        ]
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class LocalReleaseServer:
    def __init__(
        self,
        routes: dict[str, bytes],
        redirects: dict[str, str] | None = None,
    ) -> None:
        self.routes = routes
        self.redirects = redirects or {}
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path in server_ref.redirects:
                    self.send_response(302)
                    self.send_header("Location", server_ref.redirects[self.path])
                    self.end_headers()
                    return
                payload = server_ref.routes.get(self.path)
                if payload is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}/releases"

    def __enter__(self) -> LocalReleaseServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class InstallScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = host_target()

    def _run_install(
        self,
        *,
        install_dir: Path,
        download_base: str,
        version: str | None = None,
        extra_path: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "HOME": str(install_dir.parent),
            "PATH": extra_path if extra_path is not None else os.environ["PATH"],
            "RIVER_INSTALL_DIR": str(install_dir),
            "RIVER_DOWNLOAD_BASE": download_base,
        }
        if version is not None:
            env["RIVER_VERSION"] = version
        return subprocess.run(
            ["/bin/sh", str(INSTALL_SH)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_explicit_version_install_and_path_hints(self) -> None:
        tarball = make_release_tarball("0.1.0")
        asset = f"river-v0.1.0-{self.target}.tar.gz"
        checksums = f"{sha256_hex(tarball)}  {asset}\n".encode()

        routes = {
            f"/releases/download/v0.1.0/{asset}": tarball,
            "/releases/download/v0.1.0/SHA256SUMS": checksums,
        }

        with LocalReleaseServer(routes) as server, tempfile.TemporaryDirectory() as td:
            install_dir = Path(td) / "bin"
            # Not on PATH -> prints PATH hint.
            res = self._run_install(
                install_dir=install_dir,
                download_base=server.base_url,
                version="v0.1.0",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Installed river 0.1.0", res.stdout)
            self.assertIn(f'export PATH="{install_dir}:$PATH"', res.stdout)

            installed = install_dir / "river"
            self.assertTrue(installed.is_file())
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
            self.assertEqual(sorted(p.name for p in install_dir.iterdir()), ["river"])

            ver = subprocess.run(
                [str(installed), "--version"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(ver.stdout.strip(), "river 0.1.0")

            # Already on PATH (and version without leading v) -> no PATH hint.
            res2 = self._run_install(
                install_dir=install_dir,
                download_base=server.base_url,
                version="0.1.0",
                extra_path=f"{install_dir}:{os.environ['PATH']}",
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertNotIn("export PATH=", res2.stdout)

    def test_latest_redirect_install(self) -> None:
        tarball = make_release_tarball("0.2.3")
        asset = f"river-v0.2.3-{self.target}.tar.gz"
        checksums = f"{sha256_hex(tarball)}  {asset}\n".encode()

        routes = {
            "/releases/tag/v0.2.3": b"<html>v0.2.3</html>",
            f"/releases/download/v0.2.3/{asset}": tarball,
            "/releases/download/v0.2.3/SHA256SUMS": checksums,
        }
        redirects = {"/releases/latest": "/releases/tag/v0.2.3"}

        with (
            LocalReleaseServer(routes, redirects) as server,
            tempfile.TemporaryDirectory() as td,
        ):
            install_dir = Path(td) / "bin"
            res = self._run_install(
                install_dir=install_dir,
                download_base=server.base_url,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            installed = install_dir / "river"
            self.assertTrue(installed.is_file())
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
            ver = subprocess.run(
                [str(installed), "--version"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(ver.stdout.strip(), "river 0.2.3")

    def test_tampered_tarball_fails_closed_without_partial_binary(self) -> None:
        good_tarball = make_release_tarball("0.1.0")
        tampered_tarball = make_release_tarball("0.1.0-evil")
        asset = f"river-v0.1.0-{self.target}.tar.gz"
        checksums = f"{sha256_hex(good_tarball)}  {asset}\n".encode()

        routes = {
            f"/releases/download/v0.1.0/{asset}": tampered_tarball,
            "/releases/download/v0.1.0/SHA256SUMS": checksums,
        }

        with LocalReleaseServer(routes) as server, tempfile.TemporaryDirectory() as td:
            install_dir = Path(td) / "bin"
            res = self._run_install(
                install_dir=install_dir,
                download_base=server.base_url,
                version="v0.1.0",
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("SHA-256 mismatch", res.stderr)
            self.assertFalse((install_dir / "river").exists())
            if install_dir.exists():
                self.assertEqual(list(install_dir.iterdir()), [])

    def test_missing_or_duplicate_checksum_fails_closed(self) -> None:
        tarball = make_release_tarball("0.1.0")
        asset = f"river-v0.1.0-{self.target}.tar.gz"
        digest = sha256_hex(tarball)

        for label, checksums in (
            ("missing", f"{digest}  river-v0.1.0-other-target.tar.gz\n".encode()),
            (
                "duplicate",
                f"{digest}  {asset}\n{digest}  {asset}\n".encode(),
            ),
        ):
            with self.subTest(case=label):
                routes = {
                    f"/releases/download/v0.1.0/{asset}": tarball,
                    "/releases/download/v0.1.0/SHA256SUMS": checksums,
                }
                with (
                    LocalReleaseServer(routes) as server,
                    tempfile.TemporaryDirectory() as td,
                ):
                    install_dir = Path(td) / "bin"
                    res = self._run_install(
                        install_dir=install_dir,
                        download_base=server.base_url,
                        version="v0.1.0",
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertFalse((install_dir / "river").exists())

    def test_invalid_version_tag_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            install_dir = Path(td) / "bin"
            for bad_version in (
                "../evil",
                "v0.1.0/../evil",
                "v0.1",
                "v0.1.0-",
                "v0.1.0-a..b",
                "v0.1.0\nevil",
                "latest",
            ):
                with self.subTest(version=bad_version):
                    res = self._run_install(
                        install_dir=install_dir,
                        download_base="http://127.0.0.1:9/releases",
                        version=bad_version,
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("Invalid RIVER_VERSION", res.stderr)

    def test_non_loopback_http_download_base_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            install_dir = Path(td) / "bin"
            for bad_base in (
                "http://example.com/releases",
                "http://127.0.0.1.evil.com/releases",
                "http://localhost.evil.com/releases",
                "http://127.0.0.1:80@evil.com/releases",
                "file:///etc/passwd",
            ):
                with self.subTest(base=bad_base):
                    res = self._run_install(
                        install_dir=install_dir,
                        download_base=bad_base,
                        version="v0.1.0",
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("RIVER_DOWNLOAD_BASE", res.stderr)

    def test_unsafe_archive_entries_rejected(self) -> None:
        asset = f"river-v0.1.0-{self.target}.tar.gz"
        script = b'#!/bin/sh\necho "river 0.1.0"\n'

        cases = (
            (
                "parent_traversal",
                make_tarball(
                    [
                        ("river", script, 0o755, tarfile.REGTYPE),
                        ("../evil", b"owned\n", 0o644, tarfile.REGTYPE),
                    ]
                ),
            ),
            (
                "absolute_path",
                make_tarball(
                    [
                        ("river", script, 0o755, tarfile.REGTYPE),
                        ("/tmp/evil", b"owned\n", 0o644, tarfile.REGTYPE),
                    ]
                ),
            ),
            (
                "symlink_binary",
                make_tarball(
                    [],
                    link_entries=[("river", "/bin/sh", tarfile.SYMTYPE)],
                ),
            ),
        )

        for label, bad_tarball in cases:
            with self.subTest(case=label):
                checksums = f"{sha256_hex(bad_tarball)}  {asset}\n".encode()
                routes = {
                    f"/releases/download/v0.1.0/{asset}": bad_tarball,
                    "/releases/download/v0.1.0/SHA256SUMS": checksums,
                }
                with (
                    LocalReleaseServer(routes) as server,
                    tempfile.TemporaryDirectory() as td,
                ):
                    install_dir = Path(td) / "bin"
                    res = self._run_install(
                        install_dir=install_dir,
                        download_base=server.base_url,
                        version="v0.1.0",
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertFalse((install_dir / "river").exists())

    def test_preexisting_staging_symlinks_not_followed(self) -> None:
        tarball = make_release_tarball("0.1.0")
        asset = f"river-v0.1.0-{self.target}.tar.gz"
        checksums = f"{sha256_hex(tarball)}  {asset}\n".encode()
        routes = {
            f"/releases/download/v0.1.0/{asset}": tarball,
            "/releases/download/v0.1.0/SHA256SUMS": checksums,
        }
        with (
            LocalReleaseServer(routes) as server,
            tempfile.TemporaryDirectory() as td,
        ):
            root = Path(td)
            install_dir = root / "bin"
            install_dir.mkdir(parents=True)
            victim = root / "victim.txt"
            victim.write_text("untouched\n", encoding="utf-8")
            victim.chmod(0o600)

            env = {
                "HOME": str(install_dir.parent),
                "PATH": os.environ["PATH"],
                "RIVER_INSTALL_DIR": str(install_dir),
                "RIVER_DOWNLOAD_BASE": server.base_url,
                "RIVER_VERSION": "v0.1.0",
            }
            # Create `.river.<pid>` for the exact PID that execs install.sh.
            res = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    'ln -s "$2" "$RIVER_INSTALL_DIR/.river.$$"; exec /bin/sh "$1"',
                    "stage-probe",
                    str(INSTALL_SH),
                    str(victim),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            installed = install_dir / "river"
            self.assertFalse(installed.is_symlink())
            self.assertTrue(installed.is_file())
            self.assertEqual(victim.read_text(encoding="utf-8"), "untouched\n")
            self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o600)

    def test_failed_version_check_preserves_existing_install(self) -> None:
        asset = f"river-v0.2.0-{self.target}.tar.gz"
        broken_bin = b"#!/bin/sh\nexit 126\n"
        tarball = make_tarball([("river", broken_bin, 0o755, tarfile.REGTYPE)])
        checksums = f"{sha256_hex(tarball)}  {asset}\n".encode()
        routes = {
            f"/releases/download/v0.2.0/{asset}": tarball,
            "/releases/download/v0.2.0/SHA256SUMS": checksums,
        }
        with (
            LocalReleaseServer(routes) as server,
            tempfile.TemporaryDirectory() as td,
        ):
            install_dir = Path(td) / "bin"
            install_dir.mkdir(parents=True)
            existing = install_dir / "river"
            original_bytes = b'#!/bin/sh\necho "river 0.1.0"\n'
            existing.write_bytes(original_bytes)
            existing.chmod(0o755)

            res = self._run_install(
                install_dir=install_dir,
                download_base=server.base_url,
                version="v0.2.0",
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("--version", res.stderr)
            self.assertEqual(existing.read_bytes(), original_bytes)
            leftovers = [p.name for p in install_dir.iterdir() if p.name != "river"]
            self.assertEqual(leftovers, [])

    def test_loopback_mode_refuses_remote_plaintext_http_redirect(self) -> None:
        routes: dict[str, bytes] = {}
        redirects = {
            "/releases/latest": "http://198.51.100.1/releases/tag/v0.1.0",
        }
        with (
            LocalReleaseServer(routes, redirects=redirects) as server,
            tempfile.TemporaryDirectory() as td,
        ):
            install_dir = Path(td) / "bin"
            res = self._run_install(
                install_dir=install_dir,
                download_base=server.base_url,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("insecure remote HTTP redirect", res.stderr)
            self.assertFalse((install_dir / "river").exists())


class PublishReleaseTests(unittest.TestCase):
    def _run_publish(
        self,
        *,
        tag: str = "v0.1.0",
        view_stdout: str = "",
        view_stderr: str = "",
        view_rc: int = 0,
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            log_file = root / "gh.log"
            asset = root / f"river-{tag}-x86_64-unknown-linux-gnu.tar.gz"
            asset.write_bytes(b"archive")

            gh_script = fake_bin / "gh"
            gh_script.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                f'printf "%s\\n" "$*" >> "{log_file}"\n'
                'if [ "${1:-}" = "release" ] && [ "${2:-}" = "view" ]; then\n'
                f'  [ -n "{view_stdout}" ] && printf "%s\\n" "{view_stdout}"\n'
                f'  [ -n "{view_stderr}" ] && printf "%s\\n" "{view_stderr}" >&2\n'
                f"  exit {view_rc}\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            gh_script.chmod(0o755)

            env = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(root),
            }
            res = subprocess.run(
                ["/bin/sh", str(PUBLISH_RELEASE_SH), tag, str(asset)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            calls = (
                log_file.read_text(encoding="utf-8").splitlines()
                if log_file.exists()
                else []
            )
            return res, calls

    def test_new_release_creates_draft_then_publishes(self) -> None:
        res, calls = self._run_publish(view_stderr="release not found", view_rc=1)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(len(calls), 3)
        self.assertTrue(calls[0].startswith("release view v0.1.0 "))
        self.assertIn("release create v0.1.0 ", calls[1])
        self.assertIn("--draft", calls[1])
        self.assertNotIn("--prerelease", calls[1])
        self.assertIn("--verify-tag", calls[1])
        self.assertIn("--notes", calls[1])
        self.assertNotIn("--generate-notes", calls[1])
        self.assertEqual(calls[2], "release edit v0.1.0 --draft=false")

    def test_prerelease_marks_prerelease_on_create_and_draft_promotion(self) -> None:
        res, calls = self._run_publish(
            tag="v0.2.0-rc.1", view_stderr="release not found", view_rc=1
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(len(calls), 3)
        self.assertIn("release create v0.2.0-rc.1 ", calls[1])
        self.assertIn("--prerelease", calls[1])
        self.assertEqual(
            calls[2], "release edit v0.2.0-rc.1 --draft=false --prerelease"
        )

        res_draft, draft_calls = self._run_publish(
            tag="v0.2.0-rc.1", view_stdout="true", view_rc=0
        )
        self.assertEqual(res_draft.returncode, 0, msg=res_draft.stderr)
        self.assertEqual(
            draft_calls[2], "release edit v0.2.0-rc.1 --draft=false --prerelease"
        )

    def test_existing_draft_uploads_and_publishes(self) -> None:
        res, calls = self._run_publish(view_stdout="true", view_rc=0)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(len(calls), 3)
        self.assertTrue(calls[0].startswith("release view v0.1.0 "))
        self.assertIn("release upload v0.1.0 ", calls[1])
        self.assertIn("--clobber", calls[1])
        self.assertEqual(
            calls[2], "release edit v0.1.0 --draft=false --prerelease=false"
        )

    def test_already_published_release_fails_closed(self) -> None:
        res, calls = self._run_publish(view_stdout="false", view_rc=0)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("already published", res.stderr)
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].startswith("release view v0.1.0 "))

    def test_transient_view_error_fails_closed(self) -> None:
        res, calls = self._run_publish(view_stderr="HTTP 502 Bad Gateway", view_rc=1)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("502 Bad Gateway", res.stderr)
        self.assertEqual(len(calls), 1)

    def test_release_workflow_attests_before_publish_and_skips_homebrew_for_prerelease(
        self,
    ) -> None:
        wf = (CLI_ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        attest_pos = wf.index("name: Attest build provenance")
        publish_pos = wf.index("name: Publish GitHub Release")
        self.assertLess(
            attest_pos,
            publish_pos,
            "actions/attest must run before publishing the GitHub Release",
        )
        self.assertIn(
            "needs.verify-ref.outputs.is_prerelease != 'true'",
            wf,
            "update-homebrew must skip prerelease tags",
        )


class RenderHomebrewFormulaTests(unittest.TestCase):
    def _write_checksums(
        self,
        directory: Path,
        version: str,
        overrides: dict[str, str] | None = None,
        omit: set[str] | None = None,
        extra_lines: list[str] | None = None,
    ) -> tuple[Path, dict[str, str]]:
        digests: dict[str, str] = {}
        lines: list[str] = []
        for idx, target in enumerate(ALL_TARGETS, start=1):
            if omit and target in omit:
                continue
            digest = (overrides or {}).get(target, f"{idx:064x}")
            digests[target] = digest
            lines.append(f"{digest}  river-v{version}-{target}.tar.gz")
        if extra_lines:
            lines.extend(extra_lines)
        checksums_path = directory / "SHA256SUMS"
        checksums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return checksums_path, digests

    def test_renders_valid_formula_stdout_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            checksums_path, digests = self._write_checksums(td_path, "0.1.0")
            out_path = td_path / "Formula" / "river.rb"

            res_stdout = subprocess.run(
                [
                    sys.executable,
                    str(RENDER_FORMULA),
                    "--version",
                    "v0.1.0",
                    "--checksums",
                    str(checksums_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_stdout.returncode, 0, res_stdout.stderr)

            res_file = subprocess.run(
                [
                    sys.executable,
                    str(RENDER_FORMULA),
                    "--version",
                    "0.1.0",
                    "--checksums",
                    str(checksums_path),
                    "--out",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_file.returncode, 0, res_file.stderr)
            self.assertEqual(res_file.stdout, "")

            rendered = out_path.read_text(encoding="utf-8")
            self.assertEqual(rendered, res_stdout.stdout)
            self.assertIn("class River < Formula", rendered)
            self.assertIn(
                'desc "Agent-first CLI for the River Console control plane"', rendered
            )
            self.assertIn(
                'homepage "https://github.com/riverai-org/river-cli"', rendered
            )
            self.assertIn('version "0.1.0"', rendered)
            self.assertIn('license "Apache-2.0"', rendered)
            self.assertIn('bin.install "river"', rendered)
            self.assertIn(
                'generate_completions_from_executable(bin/"river", "completions")',
                rendered,
            )
            self.assertIn(
                'assert_match version.to_s, shell_output("#{bin}/river --version")',
                rendered,
            )

            for target, digest in digests.items():
                expected_url = (
                    "https://github.com/riverai-org/river-cli/releases/download/"
                    f"v0.1.0/river-v0.1.0-{target}.tar.gz"
                )
                self.assertIn(f'url "{expected_url}"', rendered)
                self.assertIn(f'sha256 "{digest}"', rendered)

    def test_fails_closed_on_missing_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            checksums_path, _ = self._write_checksums(
                Path(td), "0.1.0", omit={"x86_64-apple-darwin"}
            )
            res = subprocess.run(
                [
                    sys.executable,
                    str(RENDER_FORMULA),
                    "--version",
                    "0.1.0",
                    "--checksums",
                    str(checksums_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("x86_64-apple-darwin", res.stderr)

    def test_fails_closed_on_duplicate_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dup_line = f"{'a' * 64}  river-v0.1.0-aarch64-apple-darwin.tar.gz"
            checksums_path, _ = self._write_checksums(
                Path(td), "0.1.0", extra_lines=[dup_line]
            )
            res = subprocess.run(
                [
                    sys.executable,
                    str(RENDER_FORMULA),
                    "--version",
                    "0.1.0",
                    "--checksums",
                    str(checksums_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("duplicate", res.stderr)

    def test_fails_closed_on_invalid_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            checksums_path, _ = self._write_checksums(
                Path(td),
                "0.1.0",
                overrides={"x86_64-unknown-linux-gnu": "not-a-valid-sha256"},
            )
            res = subprocess.run(
                [
                    sys.executable,
                    str(RENDER_FORMULA),
                    "--version",
                    "0.1.0",
                    "--checksums",
                    str(checksums_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("invalid SHA-256", res.stderr)

    def test_fails_closed_on_invalid_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            checksums_path, _ = self._write_checksums(Path(td), "0.1.0")
            for bad_version in ("../evil", "0.1", '0.1.0"', "0.1.0-a..b", ""):
                with self.subTest(version=bad_version):
                    res = subprocess.run(
                        [
                            sys.executable,
                            str(RENDER_FORMULA),
                            "--version",
                            bad_version,
                            "--checksums",
                            str(checksums_path),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("invalid version", res.stderr)


if __name__ == "__main__":
    unittest.main()
