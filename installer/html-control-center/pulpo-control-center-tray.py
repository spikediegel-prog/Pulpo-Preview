#!/usr/bin/env python3
"""Pulpo Control Center tray icon (Ayatana AppIndicator).

Ubuntu GNOME ships the AppIndicator shell extension; the
gir1.2-ayatanaappindicator3 typelib is bundled by the ISO build.
Click/menu opens the HTML Control Center in the browser via
/usr/bin/pulpo-control-center. If the indicator stack is absent,
exit quietly — the app launcher still works.
"""
import subprocess
import sys

try:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3 as AppIndicator
    from gi.repository import Gtk
except Exception:
    sys.exit(0)


def open_cc(_item=None):
    subprocess.Popen(["/usr/bin/pulpo-control-center"])


def main():
    ind = AppIndicator.Indicator.new(
        "pulpo-control-center", "pulpo",
        AppIndicator.IndicatorCategory.APPLICATION_STATUS)
    ind.set_status(AppIndicator.IndicatorStatus.ACTIVE)
    ind.set_title("Pulpo Control Center")
    menu = Gtk.Menu()
    item = Gtk.MenuItem(label="Open Pulpo Control Center")
    item.connect("activate", open_cc)
    menu.append(item)
    quit_item = Gtk.MenuItem(label="Quit tray icon")
    quit_item.connect("activate", lambda _i: Gtk.main_quit())
    menu.append(quit_item)
    menu.show_all()
    ind.set_menu(menu)
    ind.set_secondary_activate_target(item)
    Gtk.main()


if __name__ == "__main__":
    main()
