#!/usr/bin/env python3
"""Show / wipe the templates stored on a libfprint match-on-chip sensor.

    sudo systemctl stop fprintd                  # only if the device is reported busy
    sudo python3 tools/sensor-templates.py        # list sensor templates vs fprintd's store
    sudo python3 tools/sensor-templates.py --clear  # also wipe ALL templates on the sensor

The sensor does 1:N identification over *every* template it holds. If it holds
templates that fprintd has no record for (e.g. enrolled under Windows, or left
behind by a delete that never reached the sensor), the identify returns their
UID and fprintd reports "no match" even though the finger was recognised.
Compare "sensor" with "fprintd store" below: every sensor entry without a
store counterpart is such an orphan. --clear sends the sensor's delete-all
command (fp_device_clear_storage); fprintd's own records are untouched, so
delete them with fprintd-delete first if you want a fully clean slate.
"""
import glob
import os
import sys

import gi
gi.require_version("FPrint", "2.0")
from gi.repository import FPrint, GLib  # noqa: E402

FINGERS = ["left-thumb", "left-index", "left-middle", "left-ring", "left-little",
           "right-thumb", "right-index", "right-middle", "right-ring", "right-little"]


def uid_of(print_):
    try:
        v = print_.get_property("fpi-data")
        return " ".join("%02x" % b for b in v.get_data_as_bytes())
    except Exception:
        return "?"


def describe(print_):
    user = print_.get_username() or "-"
    try:
        finger = FINGERS[print_.get_finger()]
    except Exception:
        finger = str(print_.get_finger())
    return f"{user:10s} {finger:14s} uid {uid_of(print_)}"


ctx = FPrint.Context.new()
devs = ctx.get_devices()
if not devs:
    sys.exit("no fingerprint devices found")
dev = devs[0]
try:
    dev.open_sync()
except GLib.Error as e:
    sys.exit(f"cannot open device ({e.message}); is fprintd holding it? try: systemctl stop fprintd")

try:
    if "--clear" in sys.argv:
        print("sending delete-all (clear_storage) to the sensor ...")
        dev.clear_storage_sync()

    sensor = dev.list_prints_sync()
    print(f"sensor ({dev.get_driver()}): {len(sensor)} template(s)")
    for p in sensor:
        print("  ", describe(p))

    user = os.environ.get("SUDO_USER") or os.environ.get("USER") or "root"
    files = sorted(f for f in glob.glob(f"/var/lib/fprint/{user}/*/*/*") if os.path.isfile(f))
    print(f"fprintd store ({user}): {len(files)} print(s)")
    sensor_uids = {uid_of(p) for p in sensor}
    for f in files:
        p = FPrint.Print.deserialize(open(f, "rb").read())
        tag = "" if uid_of(p) in sensor_uids else "   <- NOT on sensor"
        print("  ", describe(p), f"  [{f.split('/' + user + '/')[1]}]{tag}")

    orphans = [p for p in sensor if not any(uid_of(p) == uid_of(FPrint.Print.deserialize(open(f, 'rb').read())) for f in files)]
    if orphans:
        print(f"\n{len(orphans)} orphaned template(s) on the sensor cause 'verify-no-match' when they win the 1:N match.")
        print("Fix: fprintd-delete (removes the stored records), then run this script with --clear, then fprintd-enroll once.")
    else:
        print("\nsensor and fprintd store are in sync")
finally:
    dev.close_sync()
