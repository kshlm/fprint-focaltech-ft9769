#!/usr/bin/env python3
"""Per-touch accuracy test for a libfprint match-on-chip device.

Run as root (the USB device node is root-owned) with the fprintd daemon idle:
    sudo systemctl stop fprintd     # only if the script says the device is busy
    sudo python3 tools/verifytest.py [attempts] [--any]

Unlike `fprintd-verify`, which re-arms after every no-match and so reports one
touch several times, each attempt here is exactly one fp_device_verify() (or
identify(), with --any, which is what pam_fprintd does for "any finger") call
= one sensor capture. Lift the finger after every result so each attempt is a
fresh touch. Outcomes: match / no-match (sensor compared and said no) /
retry (sensor rejected the capture: not centred, quality, ...) / error.

Enrolled prints are read from fprintd's store
(/var/lib/fprint/<user>/<driver>/<device-id>/<finger-id>, root-only dir, hence
sudo); <user> is taken from $SUDO_USER.
"""
import glob
import os
import sys
import time

import gi
gi.require_version("FPrint", "2.0")
from gi.repository import FPrint, GLib  # noqa: E402

args = [a for a in sys.argv[1:] if not a.startswith("--")]
any_finger = "--any" in sys.argv
attempts = int(args[0]) if args else 10

user = os.environ.get("SUDO_USER") or os.environ.get("USER") or "root"
# fprintd 1.94 "file" storage: /var/lib/fprint/<user>/<driver>/<device-id>/<finger-id>
# (no extension; the directory is root-only, hence sudo). Finger ids: 0-4 left
# thumb..little, 5-9 right thumb..little.
files = sorted(f for f in glob.glob(f"/var/lib/fprint/{user}/*/*/*") if os.path.isfile(f))
if not files:
    sys.exit(f"no enrolled prints under /var/lib/fprint/{user}/ (run fprintd-enroll first)")

ctx = FPrint.Context.new()
devs = ctx.get_devices()
if not devs:
    sys.exit("no fingerprint devices found")
dev = devs[0]
try:
    dev.open_sync()
except GLib.Error as e:
    sys.exit(f"cannot open device ({e.message}); is fprintd holding it? try: systemctl stop fprintd")

prints = [FPrint.Print.deserialize(open(f, "rb").read()) for f in files]
mode = "identify (any enrolled print)" if any_finger else f"verify (print 1 of {len(prints)})"
print(f"device: {dev.get_name()}  driver={dev.get_driver()}  mode={mode}")
print(f"{attempts} attempts. Touch ONCE per attempt, lift the finger fully between attempts. Ctrl-C to stop.\n")

counts = {"match": 0, "no-match": 0, "retry": 0, "error": 0}
try:
    for i in range(1, attempts + 1):
        print(f"[{i}/{attempts}] touch now ... ", end="", flush=True)
        t0 = time.monotonic()
        try:
            match, _ = dev.identify_sync(prints) if any_finger else dev.verify_sync(prints[0])
            outcome = "match" if match is not None else "no-match"
            detail = ""
        except GLib.Error as e:
            outcome = "retry" if "retry" in (e.domain or "") else "error"
            detail = f"  ({e.message})"
        counts[outcome] += 1
        print(f"{outcome.upper()}  [{time.monotonic() - t0:5.2f}s]{detail}")
        time.sleep(1.0)          # give yourself time to lift the finger
except KeyboardInterrupt:
    print()
finally:
    dev.close_sync()

done = sum(counts.values())
print("\nsummary:", ", ".join(f"{k}={v}" for k, v in counts.items()))
if done:
    print(f"per-touch match rate: {counts['match'] / done:.0%}  "
          f"(true no-matches: {counts['no-match'] / done:.0%}, rejected captures: {counts['retry'] / done:.0%})")
