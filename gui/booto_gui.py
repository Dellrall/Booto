#!/usr/bin/env python3
"""booto-gui: GTK 3 desktop front end for the booto scanner.

It never mounts or reads a suspect disk itself: drives come from `booto --list-drives`,
scans run `booto -c ... -p <dir>`, and results are read from the case report booto writes.
Logic lives in booto_gui_core (tested headless); this file is widgets only.
"""

import argparse
import os
import subprocess
import sys
import tempfile
import threading

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Pango", "1.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk, Pango  # noqa: E402

GUI_DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, GUI_DIR)
import booto_gui_core as core  # noqa: E402

LOGO_PATHS = (os.path.join(os.path.dirname(GUI_DIR), "assets", "plymouth", "logo.png"),
              "/usr/share/plymouth/themes/booto/logo.png", "/usr/local/share/booto/logo.png")
SEV_COLOURS = {"CRITICAL": "#f85149", "HIGH": "#f85149", "MEDIUM": "#d29922", "LOW": "#58a6ff", "INFO": "#8b949e"}
STATUS_COLOURS = {"OK": "#2ea043", "pass": "#2ea043", "ERROR": "#f85149", "fail": "#f85149",
                  "SKIPPED": "#d29922", "NOT_RUN": "#d29922", "unknown": "#d29922"}
MAX_LOG_LINES = 5000

HELP_PAGES = (
    ("Steps", "<b>1. Pick drive.</b> Booto lists the disks it found and preselects the installed system "
              "(marked <i>Recommended</i>). Encrypted drives need <b>Unlock Read-Only</b> first.\n\n"
              "<b>2. Scan.</b> Booto mounts the drive read-only and runs seven checks: boot sectors, UEFI boot "
              "files, kernel modules, initramfs, startup hooks and accounts, package files and the Windows boot "
              "chain. Nothing on the drive is changed; the fingerprint pill proves the first 1 MiB is unchanged.\n\n"
              "<b>3. Findings.</b> Filter by severity or search. Select a finding to see what it means and "
              "what to do next.\n\n"
              "<b>4. Save report.</b> Export the sealed JSON and Markdown report to the persistence partition "
              "or a folder you choose."),
    ("Verdicts", "<b><span foreground='#2ea043'>CLEAN</span></b>: every check that applies ran and found nothing.\n\n"
                 "<b><span foreground='#d29922'>SUSPICIOUS</span></b>: only MEDIUM or lower findings. Legitimate "
                 "setups (DKMS drivers, custom boot loaders) also cause these; check them with the owner.\n\n"
                 "<b><span foreground='#f85149'>THREATS DETECTED</span></b>: at least one HIGH or CRITICAL "
                 "finding, the kind of thing a rootkit or bootkit does.\n\n"
                 "<b><span foreground='#58a6ff'>INCOMPLETE</span></b>: a check failed or could not run, so Booto "
                 "will not call the system clean. The Expert view shows which one and why."),
    ("Shortcuts", "<tt>F5</tt>        Scan\n<tt>F6</tt>        Export report\n<tt>Ctrl+F</tt>    Search findings\n"
                  "<tt>Ctrl+E</tt>    Toggle Expert view\n<tt>F1</tt>        Help\n<tt>Ctrl+Q</tt>    Quit"),
    ("Why offline?", "A rootkit runs with the same power as the system it hides in, so a program running "
                     "inside an infected system can be lied to: files, processes, network traffic and GPU use "
                     "can all be hidden. Booto runs from its own USB stick instead and reads the installed "
                     "system as plain data while it is switched off, so nothing on it gets a chance to hide.\n\n"
                     "That is also why Booto does not watch live internet or GPU usage: those numbers come "
                     "from the system being checked, and an infected system can fake them."),
)


def card(title=None, step=None):
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    box.get_style_context().add_class("card")
    if title:
        head = Gtk.Box(spacing=8)
        if step:
            n = Gtk.Label(label=str(step))
            n.get_style_context().add_class("step-num")
            head.pack_start(n, False, False, 0)
        lab = Gtk.Label(label=title, xalign=0)
        lab.get_style_context().add_class("heading")
        head.pack_start(lab, False, False, 0)
        box.pack_start(head, False, False, 0)
        box.header = head
    return box


def label(text="", css=None, wrap=False, selectable=False, xalign=0.0):
    lab = Gtk.Label(label=text, xalign=xalign)
    if wrap:
        lab.set_line_wrap(True)
        lab.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    lab.set_selectable(selectable)
    for c in (css or "").split():
        lab.get_style_context().add_class(c)
    return lab


def icon_button(icon, tooltip, css=None):
    b = Gtk.Button.new_from_icon_name(icon, Gtk.IconSize.BUTTON)
    b.set_tooltip_text(tooltip)
    b.get_accessible().set_name(tooltip)
    if css:
        b.get_style_context().add_class(css)
    return b


def set_classes(widget, prefix, key):
    ctx = widget.get_style_context()
    for c in ctx.list_classes():
        if c.startswith(prefix):
            ctx.remove_class(c)
    ctx.add_class(prefix + key)


def spawn(argv):
    """Start a helper program detached; False if it is not installed."""
    try:
        subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        return True
    except OSError:
        return False


def in_thread(work, done):
    """Run work() off the GTK thread; done(result) runs back on it."""
    def run():
        try:
            res = work()
        except Exception as e:  # reported in the UI, never lost
            res = e
        GLib.idle_add(done, res)
    threading.Thread(target=run, daemon=True).start()


class BootoWindow(Gtk.ApplicationWindow):
    def __init__(self, app, opts):
        super().__init__(application=app, title="Booto")
        self.opts = opts
        self.booto = opts.booto_bin
        self.mock = opts.mock_drives
        self.drives = []
        self.scan_dir = opts.scan_dir
        self.report = None
        self.case_id = None
        self.work_dir = None
        self.proc = None
        self.cancelled = False
        self.sev_filter = "all"
        self.selected = None
        self.set_icon_name("security-high")
        self.set_default_size(1200, 740)
        self.set_size_request(900, 600)

        self.build_header()
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=12)
        self.add(root)
        root.pack_start(self.build_banner(), False, False, 0)

        outer = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        root.pack_start(outer, True, True, 0)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_end=12)
        left.pack_start(self.build_drives(), True, True, 0)
        left.pack_start(self.build_scan(), False, False, 0)
        left.pack_start(self.build_export(), False, False, 0)
        left_scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        left_scroll.add(left)
        left_scroll.set_size_request(380, -1)
        outer.pack1(left_scroll, False, False)

        self.right = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, margin_start=12)
        self.right.pack1(self.build_findings(), True, False)
        self.expert_box = self.build_expert()
        self.right.pack2(self.expert_box, False, True)
        outer.pack2(self.right, True, False)

        self.build_accels()
        self.show_all()
        GLib.idle_add(core.dismiss_splash)
        self.expert_btn.set_active(opts.expert)
        self.on_mode_toggled(None)
        self.refresh_report_view()
        self.refresh_drives()
        in_thread(self.read_version, self.on_version)

    # ---------- header ----------
    def build_header(self):
        hb = Gtk.HeaderBar(show_close_button=True)
        hb.set_title("Booto")
        hb.set_subtitle("Offline rootkit & bootkit scanner" + ("  (demo: mock drives)" if self.mock else ""))
        self.header = hb
        logo = self.load_logo()
        if logo:
            hb.pack_start(logo)
        modes = Gtk.Box()
        modes.get_style_context().add_class("linked")
        simple = Gtk.RadioButton(label="Simple", draw_indicator=False)
        self.expert_btn = Gtk.RadioButton(label="Expert", group=simple, draw_indicator=False)
        simple.set_tooltip_text("Guided view for everyone")
        self.expert_btn.set_tooltip_text("Engine status, firmware checks and the live log (Ctrl+E)")
        self.expert_btn.connect("toggled", self.on_mode_toggled)
        modes.pack_start(simple, False, False, 0)
        modes.pack_start(self.expert_btn, False, False, 0)
        hb.set_custom_title(None)
        hb.pack_start(modes)

        power = icon_button("system-shutdown-symbolic", "Exit or power off", "danger")
        power.connect("clicked", lambda *_: self.on_power())
        hb.pack_end(power)
        helpb = icon_button("help-browser-symbolic", "Help (F1)")
        helpb.connect("clicked", lambda *_: self.on_help())
        hb.pack_end(helpb)
        tui = Gtk.Button(label="Switch to TUI")
        tui.set_tooltip_text("Open the keyboard-driven text interface in a terminal")
        tui.connect("clicked", lambda *_: self.on_tui())
        hb.pack_end(tui)
        self.set_titlebar(hb)

    def load_logo(self):
        for p in LOGO_PATHS:
            try:
                pb = GdkPixbuf.Pixbuf.new_from_file_at_scale(p, -1, 26, True)
                return Gtk.Image.new_from_pixbuf(pb)
            except GLib.Error:
                continue
        return None

    def read_version(self):
        out = subprocess.run([self.booto, "-v"], capture_output=True, text=True, errors="replace",
                             timeout=10, cwd=core.booto_cwd(self.booto))
        return core.parse_version(out.stdout + out.stderr)

    def on_version(self, version):
        if isinstance(version, str) and version:
            self.header.set_title("Booto " + version)
        elif isinstance(version, Exception):
            self.banner_text.set_text("booto was not found at %s. Start booto-gui with --booto-bin <path>." % self.booto)

    # ---------- banner ----------
    def build_banner(self):
        self.banner = Gtk.Box(spacing=16)
        self.banner.get_style_context().add_class("banner")
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.banner_title = label(css="verdict-title")
        self.banner_text = label(wrap=True)
        self.banner_counts = label(css="muted")
        for w in (self.banner_title, self.banner_text, self.banner_counts):
            text.pack_start(w, False, False, 0)
        self.banner.pack_start(text, True, True, 0)
        self.fp_pill = label(css="pill")
        self.fp_pill.set_valign(Gtk.Align.CENTER)
        self.banner.pack_end(self.fp_pill, False, False, 0)
        return self.banner

    # ---------- step 1: drives ----------
    def build_drives(self):
        c = card("Pick a drive", 1)
        self.drive_list = Gtk.ListBox()
        self.drive_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.drive_list.connect("row-selected", self.on_drive_selected)
        self.drive_list.set_placeholder(label("Looking for drives...", css="muted", wrap=True))
        sw = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        sw.set_min_content_height(160)
        sw.add(self.drive_list)
        c.pack_start(sw, True, True, 0)
        row = Gtk.Box(spacing=6)
        refresh = Gtk.Button(label="Refresh")
        refresh.connect("clicked", lambda *_: self.refresh_drives())
        folder = Gtk.Button(label="Scan Folder...")
        folder.set_tooltip_text("Scan an already-mounted system folder instead of a drive")
        folder.connect("clicked", lambda *_: self.on_pick_folder())
        self.unlock_btn = Gtk.Button(label="Unlock Read-Only")
        self.unlock_btn.set_tooltip_text("Open a LUKS or BitLocker drive read-only with its passphrase")
        self.unlock_btn.set_sensitive(False)
        self.unlock_btn.connect("clicked", lambda *_: self.on_unlock())
        for b in (refresh, folder, self.unlock_btn):
            row.pack_start(b, True, True, 0)
        c.pack_start(row, False, False, 0)
        self.target_label = label(css="muted", wrap=True)
        c.pack_start(self.target_label, False, False, 0)
        return c

    def refresh_drives(self):
        for r in self.drive_list.get_children():
            self.drive_list.remove(r)
        self.drive_list.set_placeholder(label("Looking for drives...", css="muted", wrap=True))

        def work():
            out = subprocess.run(core.build_list_drives_args(self.booto, self.mock), capture_output=True,
                                 timeout=60, cwd=core.booto_cwd(self.booto))
            try:
                return core.parse_drives(out.stdout)
            except core.BootoDataError:
                raise core.BootoDataError("this booto build cannot list drives (--list-drives); "
                                          "use Scan Folder... or the TUI") from None
        in_thread(work, self.on_drives)

    def on_drives(self, res):
        if isinstance(res, Exception):
            msg = res if isinstance(res, core.BootoDataError) else "could not run booto: %s" % res
            ph = label("No drives: %s" % msg, css="muted", wrap=True)
            ph.show()
            self.drive_list.set_placeholder(ph)
            self.drives = []
            self.update_target()
            return
        self.drives = res
        ph = label("No drives found. Plug in the disk and press Refresh.", css="muted", wrap=True)
        ph.show()
        self.drive_list.set_placeholder(ph)
        rec = core.recommended_drive(res)
        for i, d in enumerate(res):
            self.drive_list.add(self.drive_row(d, i == rec))
        self.drive_list.show_all()
        if rec is not None and not self.scan_dir:
            self.drive_list.select_row(self.drive_list.get_row_at_index(rec))
        self.update_target()

    def drive_row(self, d, recommended):
        row = Gtk.ListBoxRow()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        top = Gtk.Box(spacing=8)
        top.pack_start(label(d["kind"], css="heading"), False, False, 0)
        if recommended:
            top.pack_start(label("Recommended", css="pill badge-recommended"), False, False, 0)
        if d["is_encrypted"]:
            top.pack_start(label("Locked", css="pill badge-encrypted"), False, False, 0)
        if d["is_boot_media"]:
            top.pack_start(label("Booto USB", css="pill pill-unavailable"), False, False, 0)
        top.pack_end(label(d["size"], css="muted"), False, False, 0)
        box.pack_start(top, False, False, 0)
        extra = "  ".join(x for x in (d["label"] and '"%s"' % d["label"], d["fs_type"],
                                      "removable" if d["is_removable"] else "") if x)
        box.pack_start(label("%s   %s" % (d["dev"], extra), css="muted mono", wrap=True), False, False, 0)
        row.add(box)
        row.drive = d
        return row

    def selected_drive(self):
        row = self.drive_list.get_selected_row()
        return row.drive if row else None

    def on_drive_selected(self, _lb, row):
        if row:
            self.scan_dir = None
        self.update_target()

    def update_target(self):
        d = self.selected_drive()
        self.unlock_btn.set_sensitive(bool(d and d["is_encrypted"]) and self.proc is None)
        if self.scan_dir:
            self.target_label.set_text("Will scan folder: " + self.scan_dir)
        elif d:
            self.target_label.set_text("Will scan: %s (%s)" % (d["dev"], d["kind"]))
        else:
            self.target_label.set_text("Select a drive, or use Scan Folder...")
        self.scan_btn.set_sensitive(self.proc is None and bool(self.scan_dir or d))

    def on_pick_folder(self):
        dlg = Gtk.FileChooserDialog(title="Choose a system folder to scan", transient_for=self,
                                    action=Gtk.FileChooserAction.SELECT_FOLDER)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Select", Gtk.ResponseType.OK)
        if dlg.run() == Gtk.ResponseType.OK:
            self.scan_dir = dlg.get_filename()
            self.drive_list.unselect_all()
        dlg.destroy()
        self.update_target()

    # ---------- unlock ----------
    def on_unlock(self):
        d = self.selected_drive()
        if not d:
            return
        if self.mock:
            self.message("Demo mode", "In mock-drive mode nothing is unlocked. On a real machine Booto would set "
                         "%s read-only and open it with cryptsetup --readonly." % d["dev"])
            return
        dlg = Gtk.Dialog(title="Unlock %s read-only" % d["dev"], transient_for=self, modal=True)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Unlock", Gtk.ResponseType.OK)
        dlg.set_default_response(Gtk.ResponseType.OK)
        area = dlg.get_content_area()
        area.set_spacing(10)
        area.set_border_width(16)
        area.add(label("Enter the passphrase or BitLocker recovery key for %s.\nThe drive is opened read-only; "
                       "nothing is written to it." % d["dev"], wrap=True))
        entry = Gtk.Entry(visibility=False, activates_default=True, input_purpose=Gtk.InputPurpose.PASSWORD)
        entry.get_accessible().set_name("Passphrase")
        area.add(entry)
        dlg.show_all()
        ok = dlg.run() == Gtk.ResponseType.OK
        secret = entry.get_text()
        dlg.destroy()
        if not ok or not secret:
            return
        setro, crypt, mapped = core.build_unlock_commands(d)

        def work():
            r = subprocess.run(setro, capture_output=True, text=True, errors="replace", timeout=30)
            if r.returncode != 0:
                return "Could not set %s read-only, so it was not unlocked:\n%s" % (d["dev"], r.stderr.strip())
            # Passphrase only on stdin (--key-file=-), never on argv.
            r = subprocess.run(crypt, input=core.passphrase_stdin(secret), capture_output=True, timeout=120)
            if r.returncode != 0:
                return "cryptsetup could not open %s:\n%s" % (d["dev"], r.stderr.decode(errors="replace").strip())
            return None
        self.unlock_btn.set_sensitive(False)

        def done(err):
            if isinstance(err, Exception):
                err = "Unlock failed: %s" % err
            if err:
                self.message("Unlock failed", err)
            else:
                self.message("Unlocked", "%s is open read-only as %s." % (d["dev"], mapped))
            self.refresh_drives()
        in_thread(work, done)

    # ---------- step 2: scan ----------
    def build_scan(self):
        c = card("Scan", 2)
        self.scan_btn = Gtk.Button(label="Scan Selected Drive")
        self.scan_btn.get_style_context().add_class("primary")
        self.scan_btn.set_tooltip_text("Run all checks read-only (F5)")
        self.scan_btn.connect("clicked", lambda *_: self.on_scan())
        c.pack_start(self.scan_btn, False, False, 0)
        self.quarantine = Gtk.CheckButton(label="Save quarantined files (.zip)")
        self.quarantine.set_tooltip_text("Copy flagged files into a ZIP locked with the password \"infected\"")
        c.pack_start(self.quarantine, False, False, 0)
        self.expert_fw = Gtk.CheckButton(label="Deep firmware audit (-x)")
        self.expert_fw.set_tooltip_text("Also scan UEFI variables and dump the SPI flash read-only (slower, root)")
        c.pack_start(self.expert_fw, False, False, 0)
        self.progress = Gtk.ProgressBar(show_text=False)
        c.pack_start(self.progress, False, False, 0)
        row = Gtk.Box(spacing=8)
        self.progress_label = label("Not started", css="muted", wrap=True)
        row.pack_start(self.progress_label, True, True, 0)
        self.cancel_btn = Gtk.Button(label="Cancel")
        self.cancel_btn.set_sensitive(False)
        self.cancel_btn.connect("clicked", lambda *_: self.on_cancel())
        row.pack_end(self.cancel_btn, False, False, 0)
        c.pack_start(row, False, False, 0)
        return c

    def on_scan(self):
        if self.proc is not None:
            return
        d = self.selected_drive()
        if not (self.scan_dir or d):
            return
        self.case_id = core.make_case_id()
        self.work_dir = tempfile.mkdtemp(prefix="booto-gui-")
        args = core.build_scan_args(self.booto, self.work_dir, self.case_id,
                                    target=None if self.scan_dir else d["dev"], scan_dir=self.scan_dir,
                                    quarantine=self.quarantine.get_active(),
                                    expert_firmware=self.expert_btn.get_active() and self.expert_fw.get_active(),
                                    mock=self.mock)
        self.log_buf.set_text("$ %s\n" % " ".join(args))
        try:
            self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1,
                                         cwd=core.booto_cwd(self.booto))
        except OSError as e:
            self.proc = None
            self.report = core.incomplete_report("could not start booto: %s" % e.strerror)
            self.refresh_report_view()
            return
        self.cancelled = False
        self.report = None
        self.refresh_report_view()
        self.banner_title.set_text("SCANNING...")
        self.banner_text.set_text("Booto is reading the drive read-only. This can take a few minutes.")
        self.progress.set_fraction(0.0)
        self.progress_label.set_text("Starting...")
        self.cancel_btn.set_sensitive(True)
        self.update_target()
        proc = self.proc

        def reader():
            for line in proc.stdout:
                GLib.idle_add(self.on_scan_line, line)
            GLib.idle_add(self.on_scan_done, proc.wait())
        threading.Thread(target=reader, daemon=True).start()

    def on_scan_line(self, line):
        self.append_log(line)
        p = core.parse_progress(line)
        if p:
            step, total, engine = p
            self.progress.set_fraction((step - 1) / total)
            self.progress_label.set_text(core.progress_text(step, total, engine))
        return False

    def on_scan_done(self, rc):
        self.proc = None
        self.cancel_btn.set_sensitive(False)
        self.progress.set_fraction(1.0)
        if self.cancelled:
            self.report = core.incomplete_report("cancelled")
        else:
            try:
                self.report = core.load_report(self.work_dir, self.case_id)
            except core.BootoDataError as e:
                self.report = core.incomplete_report("no report (booto exit %d: %s)" % (rc, e))
        self.progress_label.set_text("Finished: %s" % core.verdict_display(self.report)[1])
        self.append_log("\n[booto-gui] booto exited with status %d\n" % rc)
        self.refresh_report_view()
        self.update_target()
        return False

    def on_cancel(self):
        if self.proc is not None:
            self.cancelled = True
            self.proc.terminate()
            self.progress_label.set_text("Cancelling...")

    # ---------- step 3: findings ----------
    def build_findings(self):
        c = card("Findings", 3)
        bar = Gtk.Box(spacing=8)
        filt = Gtk.Box()
        filt.get_style_context().add_class("linked")
        self.filter_btns = {}
        group = None
        for key in core.FILTERS:
            b = Gtk.RadioButton(group=group, draw_indicator=False)
            group = group or b
            b.connect("toggled", self.on_filter, key)
            self.filter_btns[key] = b
            filt.pack_start(b, False, False, 0)
        bar.pack_start(filt, False, False, 0)
        self.search = Gtk.SearchEntry(placeholder_text="Search findings (Ctrl+F)")
        self.search.connect("search-changed", lambda *_: self.findings_filter.refilter())
        bar.pack_end(self.search, True, True, 0)
        c.pack_start(bar, False, False, 0)

        self.store = Gtk.ListStore(str, str, str, str, str, int)  # sev, colour, name, where, engine, index
        self.findings_filter = self.store.filter_new()
        self.findings_filter.set_visible_func(self.finding_visible)
        tv = Gtk.TreeView(model=self.findings_filter, headers_visible=True)
        tv.set_enable_search(False)
        sev = Gtk.CellRendererText(weight=Pango.Weight.BOLD, xpad=8)
        col = Gtk.TreeViewColumn("Severity", sev, text=0, foreground=1)
        tv.append_column(col)
        for i, (title, expand) in enumerate((("Finding", True), ("Location", True), ("Engine", False)), 2):
            wide = title in ("Note", "Detail")
            cell = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END if wide else Pango.EllipsizeMode.NONE)
            column = Gtk.TreeViewColumn(title, cell, text=i)
            column.set_expand(expand)
            column.set_resizable(True)
            tv.append_column(column)
        tv.get_selection().connect("changed", self.on_finding_selected)
        self.tree = tv
        sw = Gtk.ScrolledWindow()
        sw.set_min_content_height(140)
        sw.add(tv)

        details = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=4)
        self.d_title = label(css="heading", wrap=True)
        self.d_what = label(wrap=True, selectable=True)
        self.d_next = label(wrap=True, selectable=True)
        details.pack_start(self.d_title, False, False, 0)
        details.pack_start(label("What Booto found", css="muted"), False, False, 0)
        details.pack_start(self.d_what, False, False, 0)
        details.pack_start(label("Suggested next step", css="muted"), False, False, 0)
        details.pack_start(self.d_next, False, False, 0)
        exp = Gtk.Expander(label="Technical details")
        grid = Gtk.Grid(column_spacing=12, row_spacing=4, margin_top=6)
        self.d_tech = {}
        for r, key in enumerate(("Location", "Engine", "Rule ID", "SHA-256")):
            grid.attach(label(key, css="muted"), 0, r, 1, 1)
            v = label(css="mono", wrap=True, selectable=True)
            v.set_hexpand(True)
            grid.attach(v, 1, r, 1, 1)
            self.d_tech[key] = v
        self.copy_hash = Gtk.Button(label="Copy SHA-256")
        self.copy_hash.connect("clicked", lambda *_: self.copy(self.d_tech["SHA-256"].get_text()))
        grid.attach(self.copy_hash, 1, 4, 1, 1)
        self.copy_hash.set_halign(Gtk.Align.START)
        exp.add(grid)
        details.pack_start(exp, False, False, 0)
        dsw = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        dsw.add(details)

        split = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        split.pack1(sw, True, False)
        split.pack2(dsw, True, False)
        split.set_position(220)
        c.pack_start(split, True, True, 0)
        return c

    def finding_visible(self, model, it, _data):
        if not self.report:
            return False
        f = self.report["findings"][model[it][5]]
        return core.finding_matches(f, self.sev_filter, self.search.get_text())

    def on_filter(self, btn, key):
        if btn.get_active():
            self.sev_filter = key
            self.findings_filter.refilter()

    def on_finding_selected(self, sel):
        model, it = sel.get_selected()
        f = self.report["findings"][model[it][5]] if it and self.report else None
        self.show_finding(f)

    def show_finding(self, f):
        if not f:
            self.d_title.set_text("Select a finding to see what it means and what to do next."
                                  if self.report and self.report["findings"] else "")
            for w in [self.d_what, self.d_next] + list(self.d_tech.values()):
                w.set_text("")
            self.copy_hash.set_sensitive(False)
            return
        self.d_title.set_markup('<span foreground="%s">%s</span>  %s' % (
            SEV_COLOURS[f["severity"]], f["severity"], GLib.markup_escape_text(f["name"] or f["rule"])))
        self.d_what.set_text(core.explain_finding(f))
        self.d_next.set_text(core.next_step(f))
        for key, val in (("Location", f["where"]), ("Engine", f["engine"]), ("Rule ID", f["rule"]),
                         ("SHA-256", f["hash"])):
            self.d_tech[key].set_text(val or "-")
        self.copy_hash.set_sensitive(bool(f["hash"]))

    # ---------- step 4: export ----------
    def build_export(self):
        c = card("Save report", 4)
        self.export_btn = Gtk.Button(label="Export Signed Report")
        self.export_btn.set_tooltip_text("Copy the sealed JSON and Markdown report (F6)")
        self.export_btn.connect("clicked", lambda *_: self.on_export())
        c.pack_start(self.export_btn, False, False, 0)
        self.export_status = label(css="muted mono", wrap=True, selectable=True)
        c.pack_start(self.export_status, False, False, 0)
        row = Gtk.Box(spacing=6)
        self.open_folder_btn = Gtk.Button(label="Open Folder")
        self.open_folder_btn.connect("clicked", lambda *_: self.on_open_folder())
        self.view_md_btn = Gtk.Button(label="View Markdown Report")
        self.view_md_btn.connect("clicked", lambda *_: self.on_view_markdown())
        row.pack_start(self.open_folder_btn, True, True, 0)
        row.pack_start(self.view_md_btn, True, True, 0)
        c.pack_start(row, False, False, 0)
        self.export_dir = None
        return c

    def on_export(self):
        if not self.has_report_files():
            return
        dest = core.default_export_dir(self.opts.report_dir)
        if dest is None:
            dlg = Gtk.FileChooserDialog(title="Choose where to save the report", transient_for=self,
                                        action=Gtk.FileChooserAction.SELECT_FOLDER)
            dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Save Here", Gtk.ResponseType.OK)
            os.makedirs("/tmp/booto-reports", exist_ok=True)
            dlg.set_current_folder("/tmp/booto-reports")
            dest = dlg.get_filename() if dlg.run() == Gtk.ResponseType.OK else None
            dlg.destroy()
            if not dest:
                return
        try:
            res = core.export_report(self.work_dir, self.case_id, dest)
        except OSError as e:
            self.message("Export failed", "Could not save to %s: %s" % (dest, e.strerror))
            return
        self.export_dir = dest
        self.export_status.set_text("Saved to %s\n" % dest + "\n".join("%s: %s" % r for r in res))
        self.refresh_export_buttons()

    def has_report_files(self):
        return bool(self.case_id and self.work_dir and self.proc is None and
                    os.path.isfile(os.path.join(self.work_dir, "case_%s.json" % self.case_id)))

    def refresh_export_buttons(self):
        ok = self.has_report_files()
        self.export_btn.set_sensitive(ok)
        self.view_md_btn.set_sensitive(ok)
        self.open_folder_btn.set_sensitive(ok)

    def on_open_folder(self):
        folder = self.export_dir or self.work_dir
        if not any(spawn([prog, folder]) for prog in ("thunar", "xdg-open")):
            self.message("No file manager", "Report folder: %s" % folder)

    def on_view_markdown(self):
        path = os.path.join(self.work_dir, "case_%s.md" % self.case_id)
        try:
            text = core.read_capped(path, 4 * 1024 * 1024).decode("utf-8", errors="replace")
        except core.BootoDataError as e:
            self.message("Report unavailable", str(e))
            return
        dlg = Gtk.Dialog(title="case_%s.md" % self.case_id, transient_for=self, modal=True)
        dlg.add_buttons("Close", Gtk.ResponseType.CLOSE)
        dlg.set_default_size(820, 640)
        tv = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR,
                          left_margin=12, right_margin=12, top_margin=12)
        tv.get_style_context().add_class("log")
        tv.get_buffer().set_text(text)
        sw = Gtk.ScrolledWindow(vexpand=True)
        sw.add(tv)
        dlg.get_content_area().pack_start(sw, True, True, 0)
        dlg.show_all()
        dlg.run()
        dlg.destroy()

    # ---------- expert ----------
    def build_expert(self):
        nb = Gtk.Notebook(margin_top=12)
        nb.get_style_context().add_class("card")

        eng = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=8)
        self.mod_store = Gtk.ListStore(str, str, str, str, str)  # engine, status, colour, threats, note
        eng.pack_start(self.table(self.mod_store, (("Engine", 0, None), ("Status", 1, 2), ("Threats", 3, None),
                                                   ("Note", 4, None)), 190), True, True, 0)
        self.fw_label = label(css="muted", wrap=True)
        eng.pack_start(self.fw_label, False, False, 0)
        self.fw_store = Gtk.ListStore(str, str, str, str)  # check, result, colour, detail
        eng.pack_start(self.table(self.fw_store, (("Host firmware check", 0, None), ("Result", 1, 2),
                                                  ("Detail", 3, None))), True, True, 0)
        opts = Gtk.Box(spacing=8)
        shell = Gtk.Button(label="Open Root Forensic Shell")
        shell.set_tooltip_text("Open a terminal on the live system")
        shell.connect("clicked", lambda *_: self.on_shell())
        opts.pack_start(label("Deep firmware audit (-x) is under Scan.", css="muted"), False, False, 0)
        opts.pack_end(shell, False, False, 0)
        eng.pack_start(opts, False, False, 0)
        nb.append_page(eng, Gtk.Label(label="Engines & Firmware"))

        logbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=8)
        self.log_view = Gtk.TextView(editable=False, monospace=True, cursor_visible=False,
                                     wrap_mode=Gtk.WrapMode.CHAR, left_margin=8)
        self.log_view.get_style_context().add_class("log")
        self.log_buf = self.log_view.get_buffer()
        sw = Gtk.ScrolledWindow(vexpand=True)
        sw.add(self.log_view)
        logbox.pack_start(sw, True, True, 0)
        copy = Gtk.Button(label="Copy Log")
        copy.set_halign(Gtk.Align.END)
        copy.connect("clicked", lambda *_: self.copy(self.log_buf.get_text(
            self.log_buf.get_start_iter(), self.log_buf.get_end_iter(), False)))
        logbox.pack_start(copy, False, False, 0)
        nb.append_page(logbox, Gtk.Label(label="Live Scan Log"))
        nb.set_size_request(-1, 400)
        return nb

    def table(self, store, cols, min_height=90):
        tv = Gtk.TreeView(model=store)
        for title, text_col, colour_col in cols:
            wide = title in ("Note", "Detail")
            cell = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END if wide else Pango.EllipsizeMode.NONE)
            attrs = {"text": text_col}
            if colour_col is not None:
                attrs["foreground"] = colour_col
                cell.set_property("weight", Pango.Weight.BOLD)
            col = Gtk.TreeViewColumn(title, cell, **attrs)
            col.set_resizable(True)
            col.set_expand(wide)
            tv.append_column(col)
        sw = Gtk.ScrolledWindow()
        sw.set_min_content_height(min_height)
        sw.add(tv)
        return sw

    def append_log(self, text):
        buf = self.log_buf
        buf.insert(buf.get_end_iter(), text)
        extra = buf.get_line_count() - MAX_LOG_LINES
        if extra > 0:
            buf.delete(buf.get_start_iter(), buf.get_iter_at_line(extra))
        self.log_view.scroll_to_mark(buf.get_insert(), 0.0, False, 0, 0)

    def on_mode_toggled(self, _btn):
        expert = self.expert_btn.get_active()
        self.expert_box.set_visible(expert)
        self.expert_fw.set_visible(expert)

    def on_shell(self):
        argv = core.build_terminal_args(None)
        if not argv or not spawn(argv):
            self.message("No terminal", "No terminal emulator is installed (xfce4-terminal, x-terminal-emulator "
                         "or xterm). Press Ctrl+Alt+F2 for a text console.")

    # ---------- report view ----------
    def refresh_report_view(self):
        key, title, text, counts = core.verdict_display(self.report)
        set_classes(self.banner, "banner-", key)
        self.banner_title.set_text(title)
        self.banner_text.set_text(text)
        meta = (self.report or {}).get("metadata", {})
        if self.report:
            target = meta.get("target_disk")
            self.banner_counts.set_text(counts + ("   |   Target: " + target if target else ""))
            state, pill = core.fingerprint_status(meta.get("target_first_mib_sha256_before"),
                                                  meta.get("target_first_mib_sha256_after"))
            set_classes(self.fp_pill, "pill-", state)
            self.fp_pill.set_text(pill)
            self.fp_pill.show()
        else:
            self.banner_counts.set_text("Booto never writes to the drive it scans.")
            self.fp_pill.hide()

        findings = (self.report or {}).get("findings", [])
        self.store.clear()
        indexed = sorted(enumerate(findings),
                         key=lambda pair: core.SEVERITY_RANK.get(pair[1].get("severity"), len(core.SEVERITIES)))
        for orig_idx, f in indexed:
            self.store.append([f["severity"], SEV_COLOURS[f["severity"]], f["name"] or f["rule"], f["where"],
                               f["engine"], orig_idx])
        counts = core.filter_counts(findings)
        names = {"all": "All", "high": "Critical & High", "medium": "Medium", "low": "Low"}
        for k, b in self.filter_btns.items():
            b.set_label("%s (%d)" % (names[k], counts[k]))
        self.show_finding(None)

        self.mod_store.clear()
        for m in (self.report or {}).get("modules", []):
            self.mod_store.append([m["name"], m["status"], STATUS_COLOURS.get(m["status"], "#8b949e"),
                                   str(m["threats"]), m["note"]])
        self.fw_store.clear()
        fw = (self.report or {}).get("firmware")
        if fw:
            self.fw_label.set_text("Host firmware (the machine running Booto, %s boot)" %
                                   ("UEFI" if fw["uefi_boot"] else "legacy BIOS"))
            for c in fw["checks"]:
                self.fw_store.append([c["name"], c["result"], STATUS_COLOURS.get(c["result"], "#8b949e"),
                                      c["detail"]])
        else:
            self.fw_label.set_text("Host firmware: not checked in this scan.")
        self.refresh_export_buttons()

    # ---------- header actions ----------
    def on_tui(self):
        argv = core.build_tui_args(self.booto, self.mock, expert=self.expert_btn.get_active())
        if not argv or not spawn(argv):
            self.message("No terminal", "No terminal emulator is installed. Press Ctrl+Alt+F2 and run:\n\n"
                         "    %s%s" % (self.booto, " -m" if self.mock else ""))

    def on_help(self):
        dlg = Gtk.Dialog(title="Booto help", transient_for=self, modal=True)
        dlg.add_buttons("Close", Gtk.ResponseType.CLOSE)
        dlg.set_default_size(620, 460)
        nb = Gtk.Notebook()
        for title, text in HELP_PAGES:
            lab = Gtk.Label(xalign=0, yalign=0, margin=16)
            lab.set_markup(text)
            lab.set_line_wrap(True)
            sw = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
            sw.add(lab)
            nb.append_page(sw, Gtk.Label(label=title))
        dlg.get_content_area().pack_start(nb, True, True, 0)
        dlg.show_all()
        dlg.run()
        dlg.destroy()

    def on_power(self):
        dlg = Gtk.Dialog(title="Exit Booto", transient_for=self, modal=True)
        area = dlg.get_content_area()
        area.set_spacing(8)
        area.set_border_width(16)
        area.add(label("What would you like to do?", css="heading"))
        if self.mock:
            area.add(label("Demo mode: Reboot and Power Off are disabled so a test run cannot turn off this "
                           "computer.", css="muted", wrap=True))
        actions = (("Close GUI", "close", None), ("Switch to TUI", "tui", None),
                   ("Reboot", "reboot", "danger"), ("Power Off", "poweroff", "danger"))
        for text, key, css in actions:
            b = Gtk.Button(label=text)
            if css:
                b.get_style_context().add_class(css)
            if key in ("reboot", "poweroff") and core.power_args(key, self.mock) is None:
                b.set_sensitive(False)
                b.set_tooltip_text("Disabled in --mock-drives mode")
            b.connect("clicked", lambda _b, k=key: dlg.response(actions.index(next(a for a in actions if a[1] == k))))
            area.add(b)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL)
        dlg.show_all()
        resp = dlg.run()
        dlg.destroy()
        if resp < 0:
            return
        key = actions[resp][1]
        if key == "close":
            self.close()
        elif key == "tui":
            self.on_tui()
        else:
            argv = core.power_args(key, self.mock)
            verb = "restart" if key == "reboot" else "turn off"
            if argv and self.confirm("%s this computer?" % verb.capitalize(),
                                     "Save the report first. Unsaved scan results are lost."):
                if self.proc is not None:
                    self.on_cancel()
                spawn(argv)

    # ---------- shortcuts & helpers ----------
    def build_accels(self):
        acc = Gtk.AccelGroup()
        self.add_accel_group(acc)
        ctrl = Gdk.ModifierType.CONTROL_MASK
        binds = (("F5", 0, self.on_scan), ("F6", 0, self.on_export), ("F1", 0, self.on_help),
                 ("f", ctrl, self.search.grab_focus),
                 ("e", ctrl, lambda: self.expert_btn.set_active(not self.expert_btn.get_active())),
                 ("q", ctrl, self.close))
        for key, mods, fn in binds:
            acc.connect(Gdk.keyval_from_name(key), mods, 0, lambda *_a, fn=fn: fn() or True)

    def copy(self, text):
        if text and text != "-":
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(text, -1)

    def message(self, title, text):
        dlg = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.INFO,
                                buttons=Gtk.ButtonsType.OK, text=title)
        dlg.format_secondary_text(text)
        dlg.run()
        dlg.destroy()

    def confirm(self, title, text):
        dlg = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
                                buttons=Gtk.ButtonsType.OK_CANCEL, text=title)
        dlg.format_secondary_text(text)
        ok = dlg.run() == Gtk.ResponseType.OK
        dlg.destroy()
        return ok


def parse_args(argv):
    p = argparse.ArgumentParser(prog="booto-gui", description="GTK desktop front end for the booto scanner.")
    p.add_argument("--booto-bin", default=core.default_booto_bin(GUI_DIR), help="booto binary to run")
    p.add_argument("-m", "--mock-drives", action="store_true", help="demo mode: mock drives, power actions disabled")
    p.add_argument("--scan-dir", help="preselect a local folder to scan (booto -s)")
    p.add_argument("--expert", action="store_true", help="start in the Expert view")
    p.add_argument("--report-dir", help="where Export saves reports (default /persistence/cases or ask)")
    return p.parse_args(argv)


def main(argv=None):
    opts = parse_args(sys.argv[1:] if argv is None else argv)
    if opts.scan_dir:
        opts.scan_dir = os.path.abspath(opts.scan_dir)
    css = Gtk.CssProvider()
    css.load_from_path(os.path.join(GUI_DIR, "booto_gui.css"))
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), css,
                                             Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    settings = Gtk.Settings.get_default()
    if settings:
        settings.set_property("gtk-application-prefer-dark-theme", True)
    app = Gtk.Application(application_id="org.booto.Gui")
    app.connect("activate", lambda a: BootoWindow(a, opts))
    return app.run([sys.argv[0]])


if __name__ == "__main__":
    sys.exit(main())
