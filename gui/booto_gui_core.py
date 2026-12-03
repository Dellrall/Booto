"""Pure-Python logic behind booto-gui: parsers, verdict text, filters, command lines.

No GTK here, so every function runs headless under `make test-gui`. booto-gui never
mounts or parses a disk itself: it runs `booto` and reads what booto writes, and all
of that output is treated as untrusted (sizes capped, types checked).
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import time

MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_FINDINGS = 10000
MAX_DRIVES = 256
MAX_FIELD = 4096

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
FILTERS = ("all", "high", "medium", "low")

VERDICTS = ("CLEAN", "SUSPICIOUS", "THREATS", "INCOMPLETE")
ENGINES = ("MBR/VBR", "UEFI ESP", "Kernel LKM", "Initramfs", "Preload/users", "Packages", "Windows boot")

ENGINE_FRIENDLY = {
    "MBR/VBR": "Checking the boot sectors (MBR/VBR)",
    "UEFI ESP": "Checking UEFI boot files",
    "Kernel LKM": "Checking kernel modules",
    "Initramfs": "Checking the initramfs",
    "Preload/users": "Checking startup hooks and accounts",
    "Packages": "Checking system files against packages",
    "Windows boot": "Checking the Windows boot chain",
}

PROGRESS_RE = re.compile(r"\[(\d+)/(\d+)\]\s+Running\s+(.+?)\s+engine")
CASE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,50}")
DEV_RE = re.compile(r"/dev/[A-Za-z0-9._:+-]+(?:/[A-Za-z0-9._:+-]+)*")
SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")

SPLASH_READY_FILE = "/tmp/booto-gui.ready"
SPLASH_PID_FILE = "/tmp/booto-splash.pid"


class BootoDataError(ValueError):
    """booto output that cannot be used (missing, too big, malformed)."""


# ---------- small helpers ----------

def _str(v, limit=MAX_FIELD):
    """A JSON field as a bounded str; anything that is not a string becomes ''."""
    return v[:limit] if isinstance(v, str) else ""


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def load_json_text(text):
    if isinstance(text, bytes):
        if len(text) > MAX_JSON_BYTES:
            raise BootoDataError("output too large")
        text = text.decode("utf-8", errors="replace")
    if len(text) > MAX_JSON_BYTES:
        raise BootoDataError("output too large")
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as e:
        raise BootoDataError("not valid JSON: %s" % e.__class__.__name__) from None


def read_capped(path, limit=MAX_JSON_BYTES):
    try:
        with open(path, "rb") as f:
            data = f.read(limit + 1)
    except OSError as e:
        raise BootoDataError("cannot read %s: %s" % (path, e.strerror)) from None
    if len(data) > limit:
        raise BootoDataError("%s is larger than %d bytes" % (path, limit))
    return data


# ---------- case IDs ----------

def is_safe_case_id(case_id):
    """Mirror of case_id_is_safe() in src/case_reporter.c: 1-50 of A-Z a-z 0-9 _ -."""
    return isinstance(case_id, str) and CASE_ID_RE.fullmatch(case_id) is not None


def make_case_id(now=None, suffix=None):
    """Unique per scan: booto refuses to overwrite an existing report."""
    t = time.localtime(now if now is not None else time.time())
    if suffix is None:
        suffix = os.urandom(2).hex()
    cid = "GUI-%s-%s" % (time.strftime("%Y%m%d-%H%M%S", t), suffix)
    assert is_safe_case_id(cid)
    return cid


# ---------- drives ----------

def is_safe_dev(dev):
    return isinstance(dev, str) and len(dev) < 128 and DEV_RE.fullmatch(dev) is not None and "/../" not in dev + "/"


def encryption_type(drive):
    """'bitlk', 'luks' or '' from a parsed drive."""
    text = (drive.get("fs_type", "") + " " + drive.get("kind", "")).lower()
    if "bitlocker" in text or "bitlk" in text:
        return "bitlk"
    if "luks" in text or drive.get("is_encrypted"):
        return "luks"
    return ""


def parse_drives(text):
    """`booto --list-drives` JSON -> list of drive dicts. Rows with a bad device path are dropped."""
    doc = load_json_text(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("drives"), list):
        raise BootoDataError("no \"drives\" list")
    out = []
    for d in doc["drives"][:MAX_DRIVES]:
        if not isinstance(d, dict) or not is_safe_dev(d.get("dev")):
            continue
        drive = {
            "dev": d["dev"],
            "name": _str(d.get("name"), 64) or os.path.basename(d["dev"]),
            "fs_type": _str(d.get("fs_type"), 64),
            "size": _str(d.get("size"), 32),
            "size_bytes": _int(d.get("size_bytes")),
            "label": _str(d.get("label"), 128),
            "uuid": _str(d.get("uuid"), 64),
            "kind": _str(d.get("kind"), 64),
        }
        for k in ("is_target", "is_boot_media", "is_removable", "is_encrypted"):
            drive[k] = d.get(k) is True
        drive["encryption"] = encryption_type(drive)
        drive["is_encrypted"] = drive["is_encrypted"] or bool(drive["encryption"])
        if not drive["kind"]:
            drive["kind"] = ("Encrypted (%s)" % ("BitLocker" if drive["encryption"] == "bitlk" else "LUKS")
                             if drive["is_encrypted"] else "Partition")
        out.append(drive)
    return out


def recommended_drive(drives):
    """Index of the drive to preselect: booto's target, never the boot USB; else None."""
    for i, d in enumerate(drives):
        if d["is_target"] and not d["is_boot_media"]:
            return i
    return None


# ---------- progress ----------

def parse_progress(line):
    """'[3/7] Running Kernel LKM engine' -> (3, 7, 'Kernel LKM'); anything else -> None."""
    m = PROGRESS_RE.search(line)
    if not m:
        return None
    step, total = int(m.group(1)), int(m.group(2))
    if total <= 0 or total > 100 or step > total:
        return None
    return step, total, m.group(3)


def progress_text(step, total, engine):
    return "[%d/%d] %s..." % (step, total, ENGINE_FRIENDLY.get(engine, "Running " + engine))


# ---------- case report ----------

def parse_report(text):
    """case_<id>.json (src/case_reporter.c) -> normalized dict. Unknown verdict -> INCOMPLETE."""
    doc = load_json_text(text)
    if not isinstance(doc, dict):
        raise BootoDataError("report is not a JSON object")
    meta = doc.get("case_metadata") if isinstance(doc.get("case_metadata"), dict) else {}
    summ = doc.get("findings_summary") if isinstance(doc.get("findings_summary"), dict) else {}
    verdict = _str(doc.get("verdict"), 32)
    rep = {
        "version": _str(doc.get("version"), 64),
        "verdict": verdict if verdict in VERDICTS else "INCOMPLETE",
        "metadata": {k: _str(v) for k, v in meta.items() if isinstance(k, str)},
        "total_threats": _int(summ.get("total_threats")),
        "highest_severity": _str(summ.get("highest_severity"), 16) or "NONE",
        "modules": [],
        "findings": [],
        "firmware": None,
    }
    status = doc.get("module_status") if isinstance(doc.get("module_status"), dict) else {}
    notes = doc.get("module_notes") if isinstance(doc.get("module_notes"), dict) else {}
    summ_keys = ("mbr_bootkit_threats", "uefi_bootkit_threats", "kernel_lkm_threats", "initramfs_script_threats",
                 "userland_preload_threats", "package_integrity_threats", "windows_boot_threats")
    for name, key in zip(ENGINES, summ_keys):
        rep["modules"].append({"name": name, "status": _str(status.get(name), 16) or "NOT_RUN",
                               "threats": _int(summ.get(key)), "note": _str(notes.get(name), 256)})
    findings = doc.get("findings") if isinstance(doc.get("findings"), list) else []
    for f in findings[:MAX_FINDINGS]:
        if not isinstance(f, dict):
            continue
        sev = _str(f.get("severity"), 16).upper()
        rep["findings"].append({
            "engine": _str(f.get("engine"), 64),
            "severity": sev if sev in SEVERITY_RANK else "INFO",
            "name": _str(f.get("name"), 512),
            "where": _str(f.get("where")),
            "rule": _str(f.get("rule"), 128),
            "hash": _str(f.get("hash"), 128),
            "detail": _str(f.get("detail")),
        })
    fw = doc.get("host_firmware")
    if isinstance(fw, dict):
        checks = fw.get("checks") if isinstance(fw.get("checks"), list) else []
        rep["firmware"] = {
            "uefi_boot": fw.get("uefi_boot") is True,
            "checks": [{"name": _str(c.get("name"), 128), "result": _str(c.get("result"), 16) or "unknown",
                        "detail": _str(c.get("detail"), 512)}
                       for c in checks[:64] if isinstance(c, dict)],
        }
    return rep


def load_report(report_dir, case_id):
    if not is_safe_case_id(case_id):
        raise BootoDataError("unsafe case ID")
    return parse_report(read_capped(os.path.join(report_dir, "case_%s.json" % case_id)))


def incomplete_report(reason):
    """What the GUI shows when no report could be read: never CLEAN."""
    return {"version": "", "verdict": "INCOMPLETE", "metadata": {}, "total_threats": 0,
            "highest_severity": "NONE", "modules": [], "findings": [], "firmware": None, "error": reason}


# ---------- verdict banner ----------

VERDICT_TEXT = {
    "READY": ("READY TO SCAN", "Pick a drive and press Scan. Booto only reads it; nothing on the disk is changed."),
    "CLEAN": ("CLEAN", "Every check that applies to this system ran and found no sign of a rootkit or bootkit."),
    "SUSPICIOUS": ("SUSPICIOUS", "Booto found unusual settings that legitimate software also makes; review each one."),
    "THREATS": ("THREATS DETECTED", "Booto found signs of a rootkit, bootkit or backdoor; do not trust this system."),
    "INCOMPLETE": ("INCOMPLETE", "Some checks could not run, so Booto cannot call this system clean."),
}


def verdict_display(report):
    """(css key, title, one-sentence summary, counts line) for the banner."""
    if report is None:
        title, text = VERDICT_TEXT["READY"]
        return "ready", title, text, ""
    v = report.get("verdict")
    v = v if v in VERDICTS else "INCOMPLETE"
    title, text = VERDICT_TEXT[v]
    if report.get("error"):
        text = "The scan did not finish (%s), so Booto cannot call this system clean." % report["error"]
    c = severity_counts(report.get("findings", []))
    counts = "%d critical, %d high, %d medium, %d low" % (c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"])
    return v.lower(), title, text, counts


def fingerprint_status(before, after):
    """('verified'|'mismatch'|'unavailable', pill text) from the first-MiB hashes."""
    ok_b = isinstance(before, str) and SHA256_RE.fullmatch(before) is not None
    ok_a = isinstance(after, str) and SHA256_RE.fullmatch(after) is not None
    if not (ok_b and ok_a):
        return "unavailable", "Disk fingerprint unavailable (folder scan or device not read)"
    if before.lower() == after.lower():
        return "verified", "Read-Only Verified: First 1 MiB SHA-256 unchanged"
    return "mismatch", "WARNING: First 1 MiB changed during the scan"


# ---------- findings ----------

def severity_counts(findings):
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f["severity"] if f.get("severity") in c else "INFO"] += 1
    return c


def filter_counts(findings):
    c = severity_counts(findings)
    return {"all": len(findings), "high": c["CRITICAL"] + c["HIGH"], "medium": c["MEDIUM"], "low": c["LOW"] + c["INFO"]}


def finding_matches(f, sev_filter="all", query=""):
    sev = f.get("severity", "INFO")
    if sev_filter == "high" and sev not in ("CRITICAL", "HIGH"):
        return False
    if sev_filter == "medium" and sev != "MEDIUM":
        return False
    if sev_filter == "low" and sev not in ("LOW", "INFO"):
        return False
    q = (query or "").strip().lower()
    if not q:
        return True
    hay = " ".join(f.get(k, "") for k in ("name", "where", "rule", "engine", "detail", "hash", "severity")).lower()
    return all(word in hay for word in q.split())


def filter_findings(findings, sev_filter="all", query=""):
    out = [f for f in findings if finding_matches(f, sev_filter, query)]
    return sorted(out, key=lambda f: SEVERITY_RANK.get(f.get("severity"), len(SEVERITIES)))


ENGINE_CONTEXT = {
    "MBR/VBR": "the first sectors of the disk, which run before any operating system starts",
    "UEFI ESP": "the EFI System Partition, where the firmware loads the boot loader from",
    "Kernel LKM": "the kernel modules, which run with full control of the system",
    "Initramfs": "the initramfs, the small system that runs before the real root is mounted",
    "Preload/users": "startup hooks, preloaded libraries, services and user accounts",
    "Packages": "system files compared with what the package manager installed",
    "Windows boot": "the Windows boot chain (boot manager, drivers, registry autostarts)",
}


def explain_finding(f):
    """Plain-language 'What Booto found' paragraph."""
    where = f.get("where") or "an unnamed location"
    ctx = ENGINE_CONTEXT.get(f.get("engine", ""), "the %s checks" % (f.get("engine") or "scan"))
    text = "%s, in %s. This was found while checking %s." % (f.get("name") or "A finding", where, ctx)
    if f.get("detail"):
        text += "\n\n" + f["detail"]
    return text


def next_step(f):
    """Suggested next step, by severity and then engine/rule family."""
    sev = f.get("severity", "INFO")
    engine = f.get("engine", "")
    rule = f.get("rule", "")
    if sev in ("CRITICAL", "HIGH"):
        if engine in ("MBR/VBR", "UEFI ESP") or rule.startswith(("MBR_", "UEFI_")):
            return ("Treat this machine as compromised below the operating system. Do not enter passwords on it. "
                    "Export the report, back up personal files from this live USB, then rebuild the boot area: "
                    "wipe and reinstall the OS, recreate the EFI partition, and turn Secure Boot on. "
                    "If it comes back after a reinstall, ask an expert to check the firmware.")
        if engine == "Kernel LKM" or rule.startswith(("LKM_", "BOOTO_YARA")):
            return ("A kernel-level rootkit can hide files, processes and network traffic, so the installed system "
                    "cannot check itself. Export the report, copy your personal data from this live USB, "
                    "change your passwords from a different, clean device, and reinstall the operating system.")
        if engine == "Windows boot" or rule.startswith("WIN_"):
            return ("Do not boot Windows on this machine until it is cleaned. Export the report, copy your files "
                    "from this live USB, and reinstall Windows from official media (a reset may keep the infection). "
                    "Change account passwords from a clean device.")
        return ("Something was set up to give an attacker control or a hidden way back in. Export the report, "
                "copy your personal data, change passwords from a clean device and reinstall the system. "
                "If this is a work machine, contact your IT or security team before changing anything.")
    if sev == "MEDIUM":
        return ("Legitimate setups also do this (for example DKMS or vendor drivers, custom boot loaders, admin "
                "scripts). Check whether the owner or an admin installed it on purpose. If nobody recognizes it, "
                "look up the file or rule ID and treat it as suspicious.")
    if sev == "LOW":
        return "Usually harmless. Note it, and check it only if other findings point to the same file."
    return "Information only; no action is needed."


# ---------- command lines ----------

def build_list_drives_args(booto, mock=False):
    return [booto, "--list-drives"] + (["-m"] if mock else [])


def build_scan_args(booto, report_dir, case_id, target=None, scan_dir=None,
                    quarantine=False, expert_firmware=False, mock=False):
    if not is_safe_case_id(case_id):
        raise ValueError("unsafe case ID")
    if (target is None) == (scan_dir is None):
        raise ValueError("pass exactly one of target or scan_dir")
    args = [booto, "-c"]
    if target is not None:
        if not is_safe_dev(target):
            raise ValueError("unsafe device path")
        args += ["-t", target]
    else:
        args += ["-s", os.path.abspath(scan_dir)]
    args += ["-p", report_dir, "--case-id", case_id]
    if quarantine:
        args.append("-q")
    if expert_firmware:
        args.append("-x")
    if mock:
        args.append("-m")
    return args


def booto_cwd(booto):
    """Repo checkout (bin/booto beside rules/) runs from the repo so ./rules is found."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(booto)))
    return root if os.path.isdir(os.path.join(root, "rules")) else None


def default_booto_bin(gui_dir):
    repo_bin = os.path.join(os.path.dirname(os.path.abspath(gui_dir)), "bin", "booto")
    if os.access(repo_bin, os.X_OK):
        return repo_bin
    return shutil.which("booto") or "/usr/local/bin/booto"


def parse_version(text):
    m = re.search(r"Version:\s*(\S+)", text or "")
    return m.group(1)[:32] if m else ""


TERMINALS = ("xfce4-terminal", "x-terminal-emulator", "xterm")


def build_terminal_args(command, which=shutil.which):
    """Terminal running `command` (argv list), or a shell if None. None if no terminal is installed."""
    for term in TERMINALS:
        path = which(term)
        if not path:
            continue
        if term == "xfce4-terminal":
            return [path, "--maximize"] + (["-e", shlex.join(command)] if command else [])
        if term == "xterm":
            return [path, "-maximized"] + (["-e"] + command if command else [])
        return [path] + (["-e"] + command if command else [])
    return None


def build_tui_args(booto, mock=False, which=shutil.which, expert=False):
    cmd = [booto] + (["-m"] if mock else []) + (["--expert"] if expert else [])
    return build_terminal_args(cmd, which)


def power_args(action, mock=False):
    """systemctl argv for 'reboot'/'poweroff'; None in mock mode so a test run can never act on the host."""
    if mock or action not in ("reboot", "poweroff"):
        return None
    return ["systemctl", action]


def mapper_name(dev):
    return "booto_" + re.sub(r"[^A-Za-z0-9_-]", "_", os.path.basename(dev))[:40]


def build_unlock_commands(drive):
    """(blockdev argv, cryptsetup argv, /dev/mapper path). The passphrase goes on stdin (--key-file=-)."""
    dev = drive.get("dev")
    if not is_safe_dev(dev):
        raise ValueError("unsafe device path")
    kind = drive.get("encryption") or encryption_type(drive)
    if not kind:
        raise ValueError("drive is not encrypted")
    name = mapper_name(dev)
    crypt = ["cryptsetup", "open", "--readonly"]
    if kind == "bitlk":
        crypt += ["--type", "bitlk"]
    crypt += ["--key-file=-", dev, name]
    return ["blockdev", "--setro", dev], crypt, "/dev/mapper/" + name


def passphrase_stdin(passphrase):
    """Bytes for cryptsetup --key-file=-: read whole, so no trailing newline."""
    return passphrase.encode("utf-8")


# ---------- export ----------

REPORT_SUFFIXES = (".json", ".json.sha256", ".json.sig", ".md", ".md.sha256", ".md.sig")


def report_files(report_dir, case_id):
    """[(file name, exists)] for every file a sealed case report can have, plus the public key."""
    if not is_safe_case_id(case_id):
        raise ValueError("unsafe case ID")
    names = ["case_%s%s" % (case_id, s) for s in REPORT_SUFFIXES] + ["booto_report_key.pub"]
    return [(n, os.path.isfile(os.path.join(report_dir, n))) for n in names]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_seal(path):
    """True if <path>.sha256 names the file's current SHA-256."""
    try:
        line = read_capped(path + ".sha256", 4096).decode("ascii", errors="replace")
        return line.split()[0].lower() == sha256_file(path)
    except (BootoDataError, OSError, IndexError):
        return False


def export_report(src_dir, case_id, dest_dir):
    """Copy the case files to dest_dir without overwriting. -> [(name, status)]."""
    os.makedirs(dest_dir, exist_ok=True)
    out = []
    for name, exists in report_files(src_dir, case_id):
        if not exists:
            if name.endswith(".sig"):
                out.append((name, "not signed (no report key)"))
            elif not name.endswith(".pub"):
                out.append((name, "missing"))
            continue
        src, dst = os.path.join(src_dir, name), os.path.join(dest_dir, name)
        try:
            with open(src, "rb") as fi, open(dst, "xb") as fo:  # "x": never replace earlier evidence
                shutil.copyfileobj(fi, fo)
        except FileExistsError:
            same = sha256_file(src) == sha256_file(dst)
            out.append((name, "already there" if same else "NOT copied: a different file has this name"))
            continue
        except OSError as e:
            out.append((name, "copy failed: %s" % e.strerror))
            continue
        out.append((name, "saved" if sha256_file(src) == sha256_file(dst) else "copy CHANGED: hash differs"))
    for name, status in list(out):
        if name.endswith((".json", ".md")) and status in ("saved", "already there"):
            if not verify_seal(os.path.join(dest_dir, name)):
                out[out.index((name, status))] = (name, status + ", seal does NOT match")
    return out


def default_export_dir(report_dir=None, persistence="/persistence/cases"):
    """--report-dir, else the persistence partition if writable, else None (ask the user)."""
    if report_dir:
        return report_dir
    if os.path.isdir(persistence) and os.access(persistence, os.W_OK):
        return persistence
    return None


def dismiss_splash(ready_file=SPLASH_READY_FILE, pid_file=SPLASH_PID_FILE):
    """Tell booto-splash the window is up: touch the ready file and SIGUSR1 the splash. Never raises."""
    try:
        os.close(os.open(ready_file, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o644))
    except OSError:
        pass
    try:
        fd = os.open(pid_file, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            pid = int(os.read(fd, 32).strip())
        finally:
            os.close(fd)
        # SIGUSR1 kills a process that does not handle it: only signal a live booto-splash of ours, never a reused pid.
        if pid > 1 and os.stat("/proc/%d" % pid).st_uid == os.getuid():
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                cmdline = f.read(4096)
            if b"booto-splash" in cmdline or b"booto_splash" in cmdline:
                os.kill(pid, signal.SIGUSR1)
    except (OSError, ValueError):
        pass
    return False  # one-shot GLib.idle_add callback
