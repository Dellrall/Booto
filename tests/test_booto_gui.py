"""Headless tests for gui/booto_gui_core.py (no GTK needed). Run: make test-gui"""

import json
import os
import py_compile
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GUI = os.path.join(os.path.dirname(HERE), "gui")
sys.path.insert(0, GUI)

import booto_gui_core as core  # noqa: E402

# Verbatim output of `booto -c -s <empty dir> -p <dir> --case-id T1` (1.12.4-beta).
REAL_REPORT = (
    '{"generator":"Booto","version":"0.0.0-unknown","git_hash":"unknown","case_metadata":{"case_id":"T1",'
    '"timestamp":"2026-12-02 00:36:45 UTC","examiner":"unknown","evidence_number":"","notes":"",'
    '"target_disk":"/tmp/root","target_model":"","target_serial":"","target_fs":"unknown",'
    '"target_first_mib_sha256_before":"","target_first_mib_sha256_after":"","volatility_file":"",'
    '"volatility_suspicious_rows":0},"findings_summary":{"total_threats":0,"highest_severity":"NONE",'
    '"mbr_bootkit_threats":0,"kernel_lkm_threats":0,"uefi_bootkit_threats":0,"initramfs_script_threats":0,'
    '"userland_preload_threats":0,"package_integrity_threats":0,"windows_boot_threats":0},"verdict":"INCOMPLETE",'
    '"module_status":{"MBR/VBR":"SKIPPED","UEFI ESP":"N/A","Kernel LKM":"OK","Initramfs":"N/A",'
    '"Preload/users":"OK","Packages":"SKIPPED","Windows boot":"N/A"},"module_notes":{"MBR/VBR":"no raw device",'
    '"UEFI ESP":"no EFI system partition found","Kernel LKM":"","Initramfs":"no initramfs found",'
    '"Preload/users":"","Packages":"no dpkg or pacman database","Windows boot":"not a Windows install"},'
    '"findings":[],"host_firmware":null}\n'
)

H1 = "a" * 64
H2 = "b" * 64


def threat_report():
    doc = json.loads(REAL_REPORT)
    doc["verdict"] = "THREATS"
    doc["case_metadata"]["target_first_mib_sha256_before"] = H1
    doc["case_metadata"]["target_first_mib_sha256_after"] = H1
    doc["findings_summary"]["total_threats"] = 3
    doc["findings_summary"]["kernel_lkm_threats"] = 1
    doc["findings"] = [
        {"engine": "Kernel LKM", "severity": "CRITICAL", "name": "Diamorphine LKM", "where": "/lib/modules/x/dia.ko",
         "rule": "LKM_DIAMORPHINE", "hash": H2, "detail": "Hooks sys_kill"},
        {"engine": "Preload/users", "severity": "MEDIUM", "name": "DKMS module", "where": "/etc/ld.so.preload",
         "rule": "PERSIST_LD_PRELOAD", "hash": "", "detail": ""},
        {"engine": "UEFI ESP", "severity": "LOW", "name": "Unsigned loader", "where": "/EFI/x.efi",
         "rule": "UEFI_UNSIGNED", "hash": "", "detail": ""},
    ]
    doc["host_firmware"] = {"scope": "machine running Booto", "uefi_boot": True, "checks": [
        {"name": "Secure Boot on", "result": "fail", "detail": "SecureBoot=0"},
        {"name": "Revocation list (dbx)", "result": "pass", "detail": ""}]}
    return json.dumps(doc)


class ReportTests(unittest.TestCase):
    def test_real_report(self):
        r = core.parse_report(REAL_REPORT)
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual(r["metadata"]["case_id"], "T1")
        self.assertEqual([m["status"] for m in r["modules"]], ["SKIPPED", "N/A", "OK", "N/A", "OK", "SKIPPED", "N/A"])
        self.assertEqual(r["modules"][0]["note"], "no raw device")
        self.assertIsNone(r["firmware"])
        self.assertEqual(r["findings"], [])

    def test_threat_report(self):
        r = core.parse_report(threat_report())
        self.assertEqual(r["verdict"], "THREATS")
        self.assertEqual(len(r["findings"]), 3)
        self.assertEqual(r["modules"][2], {"name": "Kernel LKM", "status": "OK", "threats": 1, "note": ""})
        self.assertEqual(r["firmware"]["checks"][0]["result"], "fail")

    def test_malformed_and_hostile(self):
        for bad in ("", "{", "[]", "null", "42", "\x00\xff", b"\xff\xfe{", "[" * 100000 + "]" * 100000):
            with self.assertRaises(core.BootoDataError):
                core.parse_report(bad)
        with self.assertRaises(core.BootoDataError):
            core.parse_report(" " * (core.MAX_JSON_BYTES + 1))

    def test_wrong_types_never_crash_or_pass(self):
        doc = {"verdict": ["CLEAN"], "case_metadata": "x", "findings_summary": [], "module_status": 5,
               "findings": [1, "x", {"severity": 7, "name": ["n"], "detail": {"a": 1}}], "host_firmware": "yes"}
        r = core.parse_report(json.dumps(doc))
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual(r["findings"], [{"engine": "", "severity": "INFO", "name": "", "where": "", "rule": "",
                                          "hash": "", "detail": ""}])
        self.assertEqual(r["modules"][0]["status"], "NOT_RUN")
        self.assertIsNone(r["firmware"])

    def test_unknown_verdict_is_incomplete(self):
        for v in ("clean", "OK", "", None, 0):
            self.assertEqual(core.parse_report(json.dumps({"verdict": v}))["verdict"], "INCOMPLETE")

    def test_findings_capped(self):
        doc = {"verdict": "THREATS", "findings": [{"severity": "LOW"}] * (core.MAX_FINDINGS + 5)}
        self.assertEqual(len(core.parse_report(json.dumps(doc))["findings"]), core.MAX_FINDINGS)

    def test_load_report_file(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "case_T1.json"), "w") as f:
                f.write(REAL_REPORT)
            self.assertEqual(core.load_report(d, "T1")["verdict"], "INCOMPLETE")
            with self.assertRaises(core.BootoDataError):
                core.load_report(d, "../T1")
            with self.assertRaises(core.BootoDataError):
                core.load_report(d, "MISSING")


class VerdictTests(unittest.TestCase):
    def test_every_verdict(self):
        self.assertEqual(core.verdict_display(None)[:2], ("ready", "READY TO SCAN"))
        for v, title in (("CLEAN", "CLEAN"), ("SUSPICIOUS", "SUSPICIOUS"), ("THREATS", "THREATS DETECTED"),
                         ("INCOMPLETE", "INCOMPLETE")):
            key, t, text, counts = core.verdict_display({"verdict": v, "findings": []})
            self.assertEqual((key, t), (v.lower(), title))
            self.assertTrue(text)
        self.assertEqual(core.verdict_display({"verdict": "BOGUS", "findings": []})[1], "INCOMPLETE")

    def test_incomplete_report_never_clean(self):
        r = core.incomplete_report("cancelled")
        key, title, text, _ = core.verdict_display(r)
        self.assertEqual(title, "INCOMPLETE")
        self.assertIn("cancelled", text)

    def test_counts(self):
        r = core.parse_report(threat_report())
        self.assertEqual(core.verdict_display(r)[3], "1 critical, 0 high, 1 medium, 1 low")

    def test_fingerprint(self):
        self.assertEqual(core.fingerprint_status(H1, H1)[0], "verified")
        self.assertEqual(core.fingerprint_status(H1, H1.upper())[0], "verified")
        self.assertEqual(core.fingerprint_status(H1, H2)[0], "mismatch")
        for b, a in (("", ""), (H1, ""), ("", H1), (None, None), ("x" * 64, "x" * 64), (H1[:63], H1[:63])):
            self.assertEqual(core.fingerprint_status(b, a)[0], "unavailable")


class FindingTests(unittest.TestCase):
    def setUp(self):
        self.f = core.parse_report(threat_report())["findings"]

    def test_filters(self):
        self.assertEqual(core.filter_counts(self.f), {"all": 3, "high": 1, "medium": 1, "low": 1})
        self.assertEqual([x["rule"] for x in core.filter_findings(self.f, "high")], ["LKM_DIAMORPHINE"])
        self.assertEqual([x["rule"] for x in core.filter_findings(self.f, "medium")], ["PERSIST_LD_PRELOAD"])
        self.assertEqual([x["rule"] for x in core.filter_findings(self.f, "low")], ["UEFI_UNSIGNED"])
        self.assertEqual(len(core.filter_findings(self.f, "all")), 3)

    def test_sorted_by_severity(self):
        self.assertEqual([x["severity"] for x in core.filter_findings(list(reversed(self.f)))],
                         ["CRITICAL", "MEDIUM", "LOW"])

    def test_search(self):
        self.assertEqual(len(core.filter_findings(self.f, "all", "dkms")), 1)
        self.assertEqual(len(core.filter_findings(self.f, "all", "  SYS_KILL  ")), 1)
        self.assertEqual(len(core.filter_findings(self.f, "all", "efi unsigned")), 1)
        self.assertEqual(len(core.filter_findings(self.f, "all", H2[:10])), 1)
        self.assertEqual(core.filter_findings(self.f, "medium", "diamorphine"), [])
        self.assertEqual(core.filter_findings(self.f, "all", "nothing-matches"), [])

    def test_next_step_every_severity(self):
        steps = {}
        for sev in core.SEVERITIES:
            for eng in core.ENGINES + ("",):
                s = core.next_step({"severity": sev, "engine": eng, "rule": ""})
                self.assertTrue(s)
                steps[(sev, eng)] = s
        self.assertIn("reinstall", steps[("CRITICAL", "MBR/VBR")])
        self.assertIn("Secure Boot", steps[("HIGH", "UEFI ESP")])
        self.assertIn("rootkit", steps[("CRITICAL", "Kernel LKM")])
        self.assertIn("Windows", steps[("HIGH", "Windows boot")])
        self.assertIn("installed it on purpose", steps[("MEDIUM", "Kernel LKM")])
        self.assertNotEqual(steps[("LOW", "")], steps[("MEDIUM", "")])
        self.assertIn("no action", steps[("INFO", "")])
        self.assertIn("firmware", core.next_step({"severity": "HIGH", "engine": "?", "rule": "UEFI_X"}))

    def test_explain(self):
        t = core.explain_finding(self.f[0])
        self.assertIn("Diamorphine LKM", t)
        self.assertIn("kernel modules", t)
        self.assertIn("Hooks sys_kill", t)
        self.assertTrue(core.explain_finding({}))


class DriveTests(unittest.TestCase):
    CONTRACT = ('{"drives":[{"dev":"/dev/nvme0n1p2","name":"nvme0n1p2","fs_type":"ext4","size":"465.0 GB",'
                '"size_bytes":499289948160,"label":"fedora","uuid":"u","is_target":true,"is_boot_media":false,'
                '"is_removable":false,"is_encrypted":false,"kind":"Linux system"}]}')

    def test_contract(self):
        d = core.parse_drives(self.CONTRACT)
        self.assertEqual(len(d), 1)
        self.assertEqual(d[0]["dev"], "/dev/nvme0n1p2")
        self.assertEqual(d[0]["size_bytes"], 499289948160)
        self.assertTrue(d[0]["is_target"])
        self.assertEqual(d[0]["encryption"], "")
        self.assertEqual(core.recommended_drive(d), 0)

    def test_encrypted_and_boot_media(self):
        doc = {"drives": [
            {"dev": "/dev/sdb1", "is_target": True, "is_boot_media": True},
            {"dev": "/dev/sda3", "fs_type": "crypto_LUKS", "is_target": False},
            {"dev": "/dev/sda4", "fs_type": "BitLocker", "kind": "Encrypted (BitLocker)"},
            {"dev": "/dev/sda5", "is_encrypted": True}]}
        d = core.parse_drives(json.dumps(doc))
        self.assertEqual([x["encryption"] for x in d], ["", "luks", "bitlk", "luks"])
        self.assertEqual(d[1]["kind"], "Encrypted (LUKS)")
        self.assertIsNone(core.recommended_drive(d))

    def test_hostile_rows_dropped(self):
        doc = {"drives": [{"dev": "/dev/sda1; rm -rf /"}, {"dev": "/etc/passwd"}, {"dev": "-t"},
                          {"dev": "/dev/../etc/shadow"}, {"dev": ["x"]}, "row", {"dev": "/dev/mapper/ok-1",
                          "is_target": "true", "size_bytes": -5, "label": 9}]}
        d = core.parse_drives(json.dumps(doc))
        self.assertEqual([x["dev"] for x in d], ["/dev/mapper/ok-1"])
        self.assertFalse(d[0]["is_target"])
        self.assertEqual((d[0]["size_bytes"], d[0]["label"]), (0, ""))

    def test_bad_output(self):
        for bad in ("booto: unrecognized option '--list-drives'", "{}", '{"drives":{}}', "[]", ""):
            with self.assertRaises(core.BootoDataError):
                core.parse_drives(bad)


class ProgressTests(unittest.TestCase):
    def test_real_line(self):
        line = "[2026-12-02 00:36:45] [INFO ] [3/7] Running Kernel LKM engine\n"
        self.assertEqual(core.parse_progress(line), (3, 7, "Kernel LKM"))
        self.assertEqual(core.progress_text(3, 7, "Kernel LKM"), "[3/7] Checking kernel modules...")
        self.assertEqual(core.parse_progress("[5/7] Running Preload/users engine"), (5, 7, "Preload/users"))
        self.assertEqual(core.progress_text(1, 9, "New"), "[1/9] Running New...")

    def test_non_progress(self):
        for line in ("Loaded 15 signed rules", "[8/7] Running X engine", "[1/0] Running X engine",
                     "[1/7] Running  engine", "UEFI ESP engine failed", ""):
            self.assertIsNone(core.parse_progress(line))


class CaseIdTests(unittest.TestCase):
    def test_safe(self):
        for ok in ("T1", "CASE-20261202_1", "a" * 50):
            self.assertTrue(core.is_safe_case_id(ok))
        for bad in ("", "a" * 51, "../x", "a/b", "a b", "x;y", "é", "a\n", None, 5):
            self.assertFalse(core.is_safe_case_id(bad))

    def test_make(self):
        cid = core.make_case_id(0, "beef")
        self.assertTrue(core.is_safe_case_id(cid))
        self.assertTrue(cid.startswith("GUI-") and cid.endswith("-beef"))
        self.assertTrue(core.is_safe_case_id(core.make_case_id()))


class ArgTests(unittest.TestCase):
    def test_list_drives(self):
        self.assertEqual(core.build_list_drives_args("/b"), ["/b", "--list-drives"])
        self.assertEqual(core.build_list_drives_args("/b", True), ["/b", "--list-drives", "-m"])

    def test_scan_target(self):
        self.assertEqual(core.build_scan_args("/b", "/r", "C1", target="/dev/sda2"),
                         ["/b", "-c", "-t", "/dev/sda2", "-p", "/r", "--case-id", "C1"])
        self.assertEqual(core.build_scan_args("/b", "/r", "C1", target="/dev/sda2", quarantine=True,
                                              expert_firmware=True, mock=True)[-3:], ["-q", "-x", "-m"])

    def test_scan_dir(self):
        args = core.build_scan_args("/b", "/r", "C1", scan_dir="/mnt/x")
        self.assertEqual(args[1:4], ["-c", "-s", "/mnt/x"])
        self.assertNotIn("-t", args)

    def test_scan_rejects(self):
        with self.assertRaises(ValueError):
            core.build_scan_args("/b", "/r", "../C1", target="/dev/sda")
        with self.assertRaises(ValueError):
            core.build_scan_args("/b", "/r", "C1", target="-x")
        with self.assertRaises(ValueError):
            core.build_scan_args("/b", "/r", "C1")
        with self.assertRaises(ValueError):
            core.build_scan_args("/b", "/r", "C1", target="/dev/a", scan_dir="/x")

    def test_tui(self):
        which = {"xfce4-terminal": "/usr/bin/xfce4-terminal"}.get
        self.assertEqual(core.build_tui_args("/usr/local/bin/booto", True, which),
                         ["/usr/bin/xfce4-terminal", "--maximize", "-e", "/usr/local/bin/booto -m"])
        self.assertEqual(core.build_tui_args("/b", False, {"xterm": "/x"}.get), ["/x", "-maximized", "-e", "/b"])
        self.assertEqual(core.build_tui_args("/b", True, {"x-terminal-emulator": "/t"}.get), ["/t", "-e", "/b", "-m"])
        self.assertIsNone(core.build_tui_args("/b", False, lambda _: None))
        self.assertEqual(core.build_terminal_args(None, which), ["/usr/bin/xfce4-terminal", "--maximize"])
        self.assertEqual(core.build_tui_args("/a b/booto", False, which)[-1], "'/a b/booto'")
        self.assertEqual(core.build_tui_args("/usr/local/bin/booto", True, which, expert=True),
                         ["/usr/bin/xfce4-terminal", "--maximize", "-e", "/usr/local/bin/booto -m --expert"])

    def test_power_guarded_in_mock(self):
        self.assertIsNone(core.power_args("poweroff", mock=True))
        self.assertIsNone(core.power_args("reboot", mock=True))
        self.assertIsNone(core.power_args("halt"))
        self.assertEqual(core.power_args("reboot"), ["systemctl", "reboot"])

    def test_unlock(self):
        setro, crypt, mapped = core.build_unlock_commands({"dev": "/dev/sda3", "fs_type": "crypto_LUKS"})
        self.assertEqual(setro, ["blockdev", "--setro", "/dev/sda3"])
        self.assertEqual(crypt, ["cryptsetup", "open", "--readonly", "--key-file=-", "/dev/sda3", "booto_sda3"])
        self.assertEqual(mapped, "/dev/mapper/booto_sda3")
        _, crypt, _ = core.build_unlock_commands({"dev": "/dev/nvme0n1p3", "kind": "Encrypted (BitLocker)"})
        self.assertEqual(crypt[3:5], ["--type", "bitlk"])
        self.assertEqual(core.passphrase_stdin("pässword"), "pässword".encode())
        with self.assertRaises(ValueError):
            core.build_unlock_commands({"dev": "/dev/sda1"})
        with self.assertRaises(ValueError):
            core.build_unlock_commands({"dev": "/dev/sda1;x", "is_encrypted": True})

    def test_passphrase_never_on_argv(self):
        secret = "hunter2-secret"
        setro, crypt, _ = core.build_unlock_commands({"dev": "/dev/sda3", "is_encrypted": True})
        self.assertNotIn(secret, " ".join(setro + crypt))
        self.assertFalse(core.passphrase_stdin(secret).endswith(b"\n"))

    def test_version_and_cwd(self):
        self.assertEqual(core.parse_version(" Version: 1.12.4-beta (Git: x)"), "1.12.4-beta")
        self.assertEqual(core.parse_version("nope"), "")
        repo = os.path.dirname(HERE)
        self.assertEqual(core.booto_cwd(os.path.join(repo, "bin", "booto")), repo)
        self.assertIsNone(core.booto_cwd("/nonexistent/bin/booto"))


class ExportTests(unittest.TestCase):
    def make_case(self, d, cid="C1"):
        for suffix in (".json", ".md"):
            p = os.path.join(d, "case_%s%s" % (cid, suffix))
            with open(p, "w") as f:
                f.write(REAL_REPORT)
            with open(p + ".sha256", "w") as f:
                f.write("%s  %s\n" % (core.sha256_file(p), os.path.basename(p)))

    def test_export_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self.make_case(src)
            res = dict(core.export_report(src, "C1", dst))
            self.assertEqual(res["case_C1.json"], "saved")
            self.assertEqual(res["case_C1.md.sha256"], "saved")
            self.assertEqual(res["case_C1.json.sig"], "not signed (no report key)")
            self.assertNotIn("booto_report_key.pub", res)
            self.assertEqual(dict(core.export_report(src, "C1", dst))["case_C1.json"], "already there")
            with open(os.path.join(dst, "case_C1.md"), "w") as f:
                f.write("tampered")
            res = dict(core.export_report(src, "C1", dst))
            self.assertIn("NOT copied", res["case_C1.md"])
            with open(os.path.join(dst, "case_C1.md")) as f:
                self.assertEqual(f.read(), "tampered")

    def test_seal_mismatch_flagged(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self.make_case(src)
            with open(os.path.join(src, "case_C1.json"), "a") as f:
                f.write(" ")
            self.assertIn("seal does NOT match", dict(core.export_report(src, "C1", dst))["case_C1.json"])
            self.assertTrue(core.verify_seal(os.path.join(dst, "case_C1.md")))

    def test_default_dir(self):
        self.assertEqual(core.default_export_dir("/r"), "/r")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(core.default_export_dir(None, d), d)
        self.assertIsNone(core.default_export_dir(None, "/nonexistent/cases"))
        with self.assertRaises(ValueError):
            core.report_files("/tmp", "../x")


class DismissSplashTests(unittest.TestCase):
    def files(self, d, pid_text):
        ready, pid = os.path.join(d, "ready"), os.path.join(d, "pid")
        with open(pid, "w") as f:
            f.write(pid_text)
        return ready, pid

    def test_signals_only_a_live_splash(self):
        with tempfile.TemporaryDirectory() as d:
            splash = subprocess.Popen(["bash", "-c", "exec -a booto-splash sleep 30"])
            other = subprocess.Popen(["sleep", "30"])
            try:
                time.sleep(0.2)  # let exec -a take effect
                ready, pid = self.files(d, "%d\n" % other.pid)
                self.assertFalse(core.dismiss_splash(ready, pid))
                self.assertTrue(os.path.exists(ready))
                self.assertIsNone(other.poll())  # a reused pid is never signalled
                ready, pid = self.files(d, "%d\n" % splash.pid)
                core.dismiss_splash(ready, pid)
                self.assertEqual(splash.wait(5), -signal.SIGUSR1)
            finally:
                for p in (splash, other):
                    p.kill()
                    p.wait()

    def test_bad_pid_files_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            for text in ("", "1", "0", "-5", "junk", "99999999999"):
                ready, pid = self.files(d, text)
                core.dismiss_splash(ready, pid)
                self.assertTrue(os.path.exists(ready))
            core.dismiss_splash(os.path.join(d, "no", "ready"), os.path.join(d, "missing"))


class SyntaxTests(unittest.TestCase):
    def test_gui_compiles(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("booto_gui.py", "booto_gui_core.py", "booto_splash.py"):
                py_compile.compile(os.path.join(GUI, name), cfile=os.path.join(d, name + "c"), doraise=True)

    def test_css_present(self):
        with open(os.path.join(GUI, "booto_gui.css")) as f:
            css = f.read()
        for colour in ("#0f1419", "#161d26", "#253040", "#e6edf3", "#2ea043", "#d29922", "#f85149", "#58a6ff"):
            self.assertIn(colour, css)


if __name__ == "__main__":
    unittest.main()
