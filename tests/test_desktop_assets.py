"""Live desktop assets: xfconf files parse, nothing mounts drives, and booto-desktop falls back to the TUI."""

import glob
import os
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

XFCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets", "xfce")


def prop(channel, path):
    node = ET.parse(os.path.join(XFCE, channel + ".xml")).getroot()
    for name in path.split("/"):
        node = next(p for p in node.findall("property") if p.get("name") == name)
    return node.get("value")


class DesktopAssets(unittest.TestCase):
    def test_xml_parses(self):
        files = glob.glob(os.path.join(XFCE, "*.xml"))
        self.assertEqual(len(files), 5)
        for f in files:
            ET.parse(f)

    def test_no_compositor_and_no_mount_icons(self):
        self.assertEqual(prop("xfwm4", "general/use_compositing"), "false")
        self.assertEqual(prop("thunar", "misc-volume-management"), "false")
        self.assertEqual(prop("xfce4-panel", "panels/dark-mode"), "true")
        self.assertEqual(prop("xfce4-panel", "panels/panel-1/background-style"), "1")
        for icon in ("show-removable", "show-filesystem", "show-home", "show-trash"):
            self.assertEqual(prop("xfce4-desktop", "desktop-icons/file-icons/" + icon), "false", icon)

    def run_desktop(self, startx_status):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "startx"), "w") as f:
                f.write("#!/bin/sh\nexit %d\n" % startx_status)
            os.chmod(os.path.join(d, "startx"), 0o755)
            env = dict(os.environ, PATH=d + ":/usr/bin:/bin", BOOTO_TUI="/bin/echo")
            return subprocess.run([os.path.join(XFCE, "booto-desktop")], env=env, capture_output=True, text=True)

    def test_falls_back_to_tui_when_x_fails(self):
        r = self.run_desktop(1)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "\n")  # BOOTO_TUI (echo) ran
        self.assertIn("starting the console TUI", r.stderr)

    def test_no_tui_after_clean_logout(self):
        r = self.run_desktop(0)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))

    def test_sets_home_and_user_when_unset(self):
        with tempfile.TemporaryDirectory() as d:
            seen = os.path.join(d, "seen")
            with open(os.path.join(d, "startx"), "w") as f:
                f.write('#!/bin/sh\nprintf "%%s:%%s" "$HOME" "$USER" > "%s"\nexit 0\n' % seen)
            os.chmod(os.path.join(d, "startx"), 0o755)
            env = {k: v for k, v in os.environ.items() if k not in ("HOME", "USER")}
            env["PATH"] = d + ":/usr/bin:/bin"
            r = subprocess.run([os.path.join(XFCE, "booto-desktop")], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0)
            with open(seen) as f:
                self.assertEqual(f.read(), "/root:root")


if __name__ == "__main__":
    unittest.main()
