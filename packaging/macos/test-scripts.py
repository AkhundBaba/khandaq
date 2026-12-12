#!/usr/bin/env python3
"""Exercise installer scripts with temporary paths and mocked system commands."""

import os
import hashlib
import importlib.util
import json
import plistlib
from pathlib import Path
import subprocess
import tempfile
import unittest


POSTINSTALL = Path(__file__).parent / "scripts" / "postinstall"
SIGNING = Path(__file__).parent / "signing.sh"


class PostinstallTests(unittest.TestCase):
    def run_postinstall(self, console_user, administrator):
        with tempfile.TemporaryDirectory(prefix="khandaq-postinstall-") as folder:
            root = Path(folder)
            log = root / "commands.log"
            config = root / "config"
            config.mkdir()
            (config / "agent.toml").write_text("existing configuration\n")
            libexec = root / "libexec"
            libexec.mkdir()
            plist = root / "app.plist"
            plist.touch()
            source = POSTINSTALL.read_text()
            source = source.replace("/usr/local/libexec/al-khandaq", str(libexec))
            source = source.replace("/private/etc/khandaq", str(config))
            source = source.replace("/Library/LaunchAgents/org.alkhandaq.app.plist", str(plist))

            commands = {
                "/usr/bin/stat": 'printf "%s\\n" "$TEST_CONSOLE_USER"',
                "/usr/bin/id": "echo 501",
                "/usr/sbin/dseditgroup": 'if [ "$2" = checkmember ]; then exit "$TEST_ADMIN_RESULT"; fi',
                "/bin/launchctl": 'if [ "$1" = print ]; then exit 1; fi',
                "$LIBEXEC/khandaq-agent": ":",
            }
            for index, (command, body) in enumerate(commands.items()):
                mock = root / f"command-{index}"
                mock.write_text(
                    '#!/bin/sh\nprintf "%s %s\\n" "$0" "$*" >> "$TEST_LOG"\n' + body + "\n"
                )
                mock.chmod(0o755)
                source = source.replace(command, str(mock))

            script = root / "postinstall"
            script.write_text(source)
            result = subprocess.run(
                ["/bin/sh", str(script)],
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "TEST_LOG": str(log),
                    "TEST_CONSOLE_USER": console_user,
                    "TEST_ADMIN_RESULT": "0" if administrator else "67",
                },
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((config / "agent.toml").read_text(), "existing configuration\n")
            return log.read_text()

    def test_administrator_gets_read_and_approval_membership(self):
        calls = self.run_postinstall("owner", administrator=True)
        self.assertIn("-o edit -a owner -t user khandaq\n", calls)
        self.assertIn("-o edit -a owner -t user khandaq-admin\n", calls)
        self.assertIn("bootstrap gui/501", calls)

    def test_standard_user_gets_read_membership(self):
        calls = self.run_postinstall("standard", administrator=False)
        self.assertIn("-o edit -a standard -t user khandaq\n", calls)
        self.assertNotIn("-o edit -a standard -t user khandaq-admin", calls)
        self.assertIn("bootstrap gui/501", calls)

    def test_no_interactive_user_only_installs_service(self):
        for name in ("", "root", "loginwindow"):
            with self.subTest(console_user=name):
                calls = self.run_postinstall(name, administrator=False)
                self.assertIn("service install", calls)
                self.assertNotIn("-o edit", calls)
                self.assertNotIn("bootstrap", calls)


class UninstallTests(unittest.TestCase):
    def run_uninstall(self, arguments, quarantine=True, restore_fails=False):
        fixture = tempfile.TemporaryDirectory(prefix="khandaq-uninstall-")
        self.addCleanup(fixture.cleanup)
        root = Path(fixture.name)
        source = (POSTINSTALL.parent.parent / "uninstall.sh").read_text()
        paths = (
            "/usr/local/libexec/al-khandaq", "/usr/local/bin",
            "/Library/Application Support/Al-Khandaq", "/Library/Logs/Al-Khandaq",
            "/Library/LaunchDaemons", "/Library/LaunchAgents", "/Applications/Al-Khandaq.app",
            "/private/etc/khandaq", "/private/var/run/khandaq",
        )
        for original in paths:
            destination = root / original.lstrip("/")
            destination.mkdir(parents=True, exist_ok=True)
            source = source.replace(original, str(destination))
        data = root / "Library/Application Support/Al-Khandaq"
        (data / "khandaq.db").write_text("retained database")
        quarantine_dir = data / "quarantine"
        quarantine_dir.mkdir()
        if quarantine:
            (quarantine_dir / "item.json").write_text("fixture metadata")
            (quarantine_dir / "item.bin").write_text("fixture contents")
        config = root / "private/etc/khandaq/agent.toml"
        config.write_text("retained settings")
        policy = config.parent / "policy.d"
        policy.mkdir()
        (policy / "managed.toml").write_text("retained policy")
        libexec = root / "usr/local/libexec/al-khandaq"
        agent = libexec / "khandaq-agent"
        agent.write_text(
            '#!/bin/sh\n'
            'if [ "$2" = delete-quarantine ]; then /bin/rm -f "$TEST_QUARANTINE"/*; fi\n'
            'if [ "$2" = restore-quarantine ]; then exit "$TEST_RESTORE_RESULT"; fi\n'
        )
        agent.chmod(0o755)
        commands = {
            "/usr/bin/id": "echo 0",
            "/bin/launchctl": "exit 1",
            "/bin/ps": ":",
            "/usr/bin/pkill": ":",
            "/usr/bin/dscl": ":",
            "/usr/sbin/pkgutil": ":",
        }
        for index, (command, body) in enumerate(commands.items()):
            mock = root / f"command-{index}"
            mock.write_text("#!/bin/sh\n" + body + "\n")
            mock.chmod(0o755)
            source = source.replace(command, str(mock))
        script = root / "uninstall-under-test.sh"
        script.write_text(source)
        result = subprocess.run(
            ["/bin/sh", str(script), *arguments], capture_output=True, text=True, timeout=10,
            env={**os.environ, "TEST_QUARANTINE": str(quarantine_dir),
                 "TEST_RESTORE_RESULT": "1" if restore_fails else "0"},
        )
        return result, root

    def test_normal_removal_retains_data_settings_and_quarantine(self):
        result, root = self.run_uninstall(["--quarantine=keep"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((root / "Library/Application Support/Al-Khandaq/khandaq.db").read_text(), "retained database")
        self.assertTrue((root / "private/etc/khandaq/agent.toml").exists())
        self.assertTrue((root / "Library/Application Support/Al-Khandaq/quarantine/item.bin").exists())
        self.assertFalse((root / "usr/local/libexec/al-khandaq").exists())

    def test_purge_keeps_quarantine_and_managed_policy(self):
        result, root = self.run_uninstall(["--purge", "--quarantine=keep"])
        self.assertEqual(result.returncode, 0, result.stderr)
        data = root / "Library/Application Support/Al-Khandaq"
        self.assertFalse((data / "khandaq.db").exists())
        self.assertEqual((data / "quarantine/item.bin").read_text(), "fixture contents")
        self.assertFalse((root / "private/etc/khandaq/agent.toml").exists())
        self.assertTrue((root / "private/etc/khandaq/policy.d/managed.toml").exists())

    def test_explicit_quarantine_deletion_allows_complete_data_removal(self):
        result, root = self.run_uninstall(["--purge", "--quarantine=delete"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((root / "Library/Application Support/Al-Khandaq").exists())

    def test_purge_with_empty_quarantine_removes_data(self):
        result, root = self.run_uninstall(["--purge", "--quarantine=keep"], quarantine=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((root / "Library/Application Support/Al-Khandaq").exists())

    def test_failed_restore_preserves_quarantine_and_recovery_program(self):
        result, root = self.run_uninstall(["--purge", "--quarantine=restore"], restore_fails=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((root / "Library/Application Support/Al-Khandaq/quarantine/item.bin").exists())
        self.assertTrue((root / "usr/local/libexec/al-khandaq/khandaq-agent").exists())


class SigningKitTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(prefix="khandaq-kit-")
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        spec = importlib.util.spec_from_file_location("verify_kit", SIGNING.parent / "verify-signing-kit.py")
        self.kit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.kit)
        self.libexec = self.root / "root/usr/local/libexec/al-khandaq"
        self.libexec.mkdir(parents=True)
        cli = self.root / "root/usr/local/bin/khandaq"
        cli.parent.mkdir(parents=True)
        programs = {name: self.libexec / name for name in ("khandaq-agent", "khandaq-scan-worker", "khandaq-approve")}
        programs["khandaq"] = cli
        lines = []
        for name, path in programs.items():
            path.write_bytes(name.encode())
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}")
        (self.libexec / "khandaq-binaries.sha256").write_text("\n".join(lines) + "\n")
        (self.root / "root/Applications/Al-Khandaq.app").mkdir(parents=True)
        (self.root / "scripts").mkdir()
        (self.root / "scripts/postinstall").write_text("fixture installer")
        (self.root / "metadata.json").write_text(json.dumps({
            "version": "1.0.0", "profile": "debug", "agent_only": False, "archs": "arm64",
        }))
        (self.root / "signing-kit.json").write_text(json.dumps(self.kit.inventory(self.root)))

    def test_unchanged_kit_accepts_returned_integrity_signature(self):
        (self.libexec / "khandaq-binaries.sha256.sig").write_text("returned offline signature")
        self.assertEqual(self.kit.verify(self.root, "1.0.0", "debug", False), "arm64")

    def test_changed_binary_or_installer_script_is_refused(self):
        for path in (self.libexec / "khandaq-agent", self.root / "scripts/postinstall"):
            with self.subTest(path=path):
                original = path.read_bytes()
                path.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    self.kit.verify(self.root, "1.0.0", "debug", False)
                path.write_bytes(original)

    def test_wrong_version_profile_or_variant_is_refused(self):
        for args in (("2.0.0", "debug", False), ("1.0.0", "release", False), ("1.0.0", "debug", True)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.kit.verify(self.root, *args)

    def test_unexpected_file_and_link_are_refused(self):
        path = self.root / "scripts/extra"
        path.write_text("unexpected")
        with self.assertRaises(ValueError):
            self.kit.verify(self.root, "1.0.0", "debug", False)
        path.unlink()
        path.symlink_to(self.libexec / "khandaq-agent")
        with self.assertRaises(ValueError):
            self.kit.verify(self.root, "1.0.0", "debug", False)

    def test_linked_returned_signature_is_refused(self):
        (self.libexec / "khandaq-binaries.sha256.sig").symlink_to(self.root / "metadata.json")
        with self.assertRaises(ValueError):
            self.kit.verify(self.root, "1.0.0", "debug", False)


class SigningTests(unittest.TestCase):
    def run_signing(self, script, variables=None):
        with tempfile.TemporaryDirectory(prefix="khandaq-signing-") as folder:
            root = Path(folder)
            log = root / "commands.log"
            commands = {
                "codesign": '''if [ "$1" = --display ]; then echo "Authority=$TEST_AUTHORITY" >&2; fi
                if [ "$1" = --force ] && [ "${TEST_SIGN_FAILURE:-}" != "" ]; then
                    if [ ! -f "$TEST_LOG.sign" ] || [ "${TEST_SIGN_ALWAYS_FAIL:-0}" = 1 ]; then
                        touch "$TEST_LOG.sign"
                        printf '%s\\n' "$TEST_SIGN_FAILURE" >&2
                        exit 1
                    fi
                fi''',
                "xcrun": '''if [ "$1" = notarytool ]; then
                    printf '{"id":"test-submission","status":"%s"}\\n' "$TEST_NOTARY_STATUS"
                    if [ "$2" = submit ]; then
                        exit "${TEST_NOTARY_SUBMIT_RESULT:-0}"
                    fi
                    attempts=0
                    if [ -f "$TEST_LOG.wait" ]; then attempts=$(cat "$TEST_LOG.wait"); fi
                    attempts=$((attempts + 1))
                    printf '%s\\n' "$attempts" > "$TEST_LOG.wait"
                    if [ "$attempts" -le "${TEST_NOTARY_WAIT_TIMEOUTS:-0}" ]; then exit 124; fi
                fi''',
                "plutil": '''if [ "$2" = id ]; then
                    printf '%s\\n' test-submission
                else
                    printf '%s\\n' "$TEST_NOTARY_STATUS"
                fi''',
            }
            for name, body in commands.items():
                command = root / name
                command.write_text(
                    '#!/bin/sh\nprintf "%s" "$(basename "$0")" >> "$TEST_LOG"\n'
                    'printf " <%s>" "$@" >> "$TEST_LOG"\nprintf "\\n" >> "$TEST_LOG"\n'
                    + body + "\n"
                )
                command.chmod(0o755)
            env = {key: value for key, value in os.environ.items() if not key.startswith("KHANDAQ_")}
            env.update({
                "PATH": f"{root}:{env['PATH']}",
                "TEST_LOG": str(log),
                "TEST_AUTHORITY": "Developer ID Application: Unit Test",
                "TEST_NOTARY_STATUS": "Accepted",
                "KHANDAQ_MACOS_APP_IDENTITY": "Developer ID Application: Unit Test",
                "KHANDAQ_MACOS_INSTALLER_IDENTITY": "Developer ID Installer: Unit Test",
                "KHANDAQ_MACOS_NOTARY_PROFILE": "test profile",
                **(variables or {}),
            })
            result = subprocess.run(
                ["/bin/bash", "-eu", "-c", 'source "$1"\n' + script, "signing-test", str(SIGNING.resolve())],
                cwd=root, env=env, capture_output=True, text=True, timeout=10,
            )
            return result, log.read_text() if log.exists() else ""

    def test_signed_code_has_runtime_timestamp_and_scoped_entitlements(self):
        result, calls = self.run_signing('macos_sign_code "scanner tool" "scanner entitlements.plist"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("<--options> <runtime> <--timestamp>", calls)
        self.assertIn("<--entitlements> <scanner entitlements.plist> <scanner tool>", calls)
        self.assertIn("<Developer ID Application: Unit Test>", calls)
        self.assertIn("<--verify> <--strict>", calls)

    def test_wrong_application_certificate_is_refused(self):
        result, _ = self.run_signing('macos_sign_code app', {"TEST_AUTHORITY": "Apple Development: Unit Test"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Developer ID Application signature is required", result.stderr)

    def test_delayed_keychain_approval_retries_timestamped_signing_once(self):
        result, calls = self.run_signing(
            'macos_sign_code app', {"TEST_SIGN_FAILURE": "timestamps differ by 485 seconds - check your system clock"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls.count("codesign <--force>"), 2)
        self.assertEqual(calls.count("<--options> <runtime> <--timestamp>"), 2)
        self.assertIn("<--verify> <--strict>", calls)

    def test_persistent_timestamp_failure_stops_signing(self):
        result, calls = self.run_signing(
            'macos_sign_code app',
            {"TEST_SIGN_FAILURE": "timestamps differ by 485 seconds", "TEST_SIGN_ALWAYS_FAIL": "1"},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls.count("codesign <--force>"), 2)
        self.assertNotIn("<--verify>", calls)

    def test_other_signing_errors_stop_without_retry(self):
        result, calls = self.run_signing('macos_sign_code app', {"TEST_SIGN_FAILURE": "User interaction is not allowed"})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls.count("codesign <--force>"), 1)
        self.assertNotIn("<--verify>", calls)

    def test_notarization_checks_acceptance_before_stapling(self):
        script = 'macos_notarize app.zip result.json\nmacos_staple app'
        result, calls = self.run_signing(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("<--keychain-profile> <test profile>", calls)
        self.assertIn("<stapler> <validate> <app>", calls)
        rejected, calls = self.run_signing(script, {"TEST_NOTARY_STATUS": "Invalid"})
        self.assertNotEqual(rejected.returncode, 0)
        self.assertNotIn("<stapler>", calls)

    def test_incomplete_signing_configuration_is_refused(self):
        cases = [
            {"KHANDAQ_MACOS_INSTALLER_IDENTITY": ""},
            {"KHANDAQ_MACOS_APP_IDENTITY": ""},
            {"KHANDAQ_RELEASE_BUILD": "1", "KHANDAQ_MACOS_NOTARY_PROFILE": ""},
        ]
        for variables in cases:
            with self.subTest(variables=variables):
                result, calls = self.run_signing("macos_signing_setup", variables)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, "")

    def test_notarization_timeouts_wait_for_the_same_submission(self):
        result, calls = self.run_signing(
            'macos_notarize app.zip result.json\nmacos_staple app',
            {"TEST_NOTARY_SUBMIT_RESULT": "124", "TEST_NOTARY_WAIT_TIMEOUTS": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls.count("<notarytool> <submit>"), 1)
        self.assertEqual(calls.count("<notarytool> <wait> <test-submission>"), 2)
        self.assertIn("<stapler> <validate> <app>", calls)

    def test_rejection_after_a_timeout_stops_packaging(self):
        result, calls = self.run_signing(
            'macos_notarize app.zip result.json\nmacos_staple app',
            {"TEST_NOTARY_SUBMIT_RESULT": "124", "TEST_NOTARY_STATUS": "Invalid"},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("<notarytool> <wait> <test-submission>", calls)
        self.assertNotIn("<stapler>", calls)

    def test_notarization_submission_errors_stop_packaging(self):
        result, calls = self.run_signing(
            'macos_notarize app.zip result.json\nmacos_staple app',
            {"TEST_NOTARY_SUBMIT_RESULT": "1"},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("<notarytool> <wait>", calls)
        self.assertNotIn("<stapler>", calls)


class UnsignedBinaryInputsTests(unittest.TestCase):
    def test_binary_inputs_do_not_need_or_use_signing_credentials(self):
        import platform
        if platform.system() != "Darwin":
            self.skipTest("macOS binary preparation")
        repo = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory(prefix="khandaq-unsigned-inputs-") as folder:
            root = Path(folder)
            target, output, commands = root / "target", root / "out", root / "commands"
            commands.mkdir()
            for triple in ["aarch64-apple-darwin", "x86_64-apple-darwin"]:
                for name in ["khandaq-agent", "khandaq-scan-worker", "khandaq", "khandaq-app"]:
                    p = target / triple / "release" / name
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(b"synthetic unsigned staging fixture")
                    p.chmod(0o755)
            (commands / "lipo").write_text('#!/bin/sh\ncp "$2" "$5"\n')
            (commands / "codesign").write_text('#!/bin/sh\necho unexpected-signing >&2\nexit 99\n')
            for p in commands.iterdir():
                p.chmod(0o755)
            env = {k: v for k, v in os.environ.items() if not k.startswith("KHANDAQ_")}
            env.update({"KHANDAQ_RELEASE_BUILD": "1", "CARGO_TARGET_DIR": str(target), "OUT": str(output),
                        "PATH": str(commands) + os.pathsep + os.environ.get("PATH", "")})
            result = subprocess.run(["bash", str(repo / "packaging/build-macos.sh"), "--binaries-only", "--skip-build"],
                                    env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            info = json.loads((output / "BUILDINFO.json").read_text())
            self.assertFalse(info["signed"])
            self.assertEqual(len(info["files"]), 11)
            self.assertIn("LICENSE.txt", info["files"])
            self.assertIn("SOURCE.txt", info["files"])
            self.assertFalse(list(output.rglob("*.pkg")))
            self.assertFalse(list(output.rglob("*.app")))

    def test_binary_inputs_cannot_be_combined_with_signing_or_debug(self):
        builder = Path(__file__).resolve().parents[1] / "build-macos.sh"
        for extra in [["--prepare-signing"], ["--signing-kit", "unused"], ["--debug"]]:
            result = subprocess.run(["bash", str(builder), "--binaries-only", *extra], capture_output=True)
            self.assertEqual(result.returncode, 2)


class LoginItemPlistTests(unittest.TestCase):
    def test_login_item_is_associated_with_the_app_bundle(self):
        """System Settings > Login Items shows the app's name and icon only through this key."""
        here = Path(__file__).parent
        item = plistlib.loads((here / "org.alkhandaq.app.plist").read_bytes())
        app = json.loads((here.parent.parent / "crates" / "khandaq-app" / "tauri.conf.json").read_text(encoding="utf-8"))
        self.assertEqual(item["Label"], "org.alkhandaq.app")
        self.assertEqual(item["AssociatedBundleIdentifiers"], app["identifier"])


if __name__ == "__main__":
    unittest.main()
