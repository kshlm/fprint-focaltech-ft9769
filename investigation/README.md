# FocalTech FT9769 "ESS" (USB 2808:a753) — Windows driver analysis

Target device: ASUS ROG Ally (RC71L) power-button fingerprint reader, `USB\VID_2808&PID_A753`
(INF comment: `RTS5813 + FT9769R2`). Linux support = upstream `focaltech_moc` driver + the
`a753` ID line (see `../PKGBUILD`, `../ft9769.patch`, `../verify-retry.patch`).

Question that motivated this: *enroll works, verify works, but there are many
`verify-no-match` results — does the Windows driver do something different that makes the
sensor more reliable?*

Method: static reverse engineering of the official Windows driver package (no Windows
partition on this machine, no USB trace available). Everything below is from the binaries
unless marked **(inference)**.

---

## 1. TL;DR

**Root cause of the flakiness (found after the Windows analysis, from the Linux-side trace —
see §8):** the sensor still holds fingerprint templates that fprintd has no record for — most
likely enrolled under Windows Hello before Windows was removed. The sensor identifies 1:N
against *all* its templates; when a stale one wins, it returns a UID fprintd doesn't know and
fprintd reports `verify-no-match` although the finger was recognised. The chip had 7 templates
vs. 1 in fprintd's store. It stays that way because the driver's delete never reaches the
sensor on this firmware (unsupported `0xaf` user-id table → `BY_UID` lookup misses → silent
"success"), so every re-enroll leaks a template. Fixed in `delete-fix.patch` (1.94.100-4);
cleanup with `tools/sensor-templates.py --clear`.

Findings from the Windows driver analysis:

| Finding | Evidence |
|---|---|
| **Windows Hello matches on the sensor (firmware), not on the host.** The Windows config used for login is the WBF "Secure" configuration (`SensorMode=2`), whose engine adapter implements the match-on-chip entry points. libfprint's `focaltech_moc` uses the same firmware matcher and the same core commands. | `FtWbioDriverUmdf.inf` `[DriverPlugInAddReg]`; `ftSecureEngineAdapter.dll` exports `EngineAdapterIdentifyFeatureSetSecure`, `EngineAdapterCreateEnrollmentAuthenticated`; the *legacy* adapter `ftWbioEngineAdapter.dll` is the one that dumps raw images (`C:\Focal_FPData\..._identify_ok.raw`) | 
| **Same wire protocol as libfprint**: `02 | len_lo | len_hi | cmd | payload… | XOR(len_lo..payload)`, bulk IN/OUT pipes. | `ff_sc_WriteData` + `focaltech_moc_compose_cmd` are identical in structure |
| **Windows sends extra init/config commands libfprint never sends**: `0x37` anti-mistouch, `0x35` power mode, `0x82` "sensor initial" (payload `0x74…`), `0x34` ST status, `0x30` firmware version, `0x3d/0x3f` secure-chip UID, `0xad` enrolled count, plus a secure-connect handshake (`0xa0` + 100 bytes from the adapter, then `0xa1`, ~1174-byte reply). | `notes/umdf-command-table.txt`, `notes/umdf-command-usage.txt` |
| **Windows retries captures internally** (`feature.iRescanTimes`, `algo.get_image_retry`) and Windows Hello's UI re-prompts silently, so Windows *feels* more reliable. A no-match is reported to the user only after the driver/OS-level retry policy is exhausted. **(inference from parameter names; loop not traced)** | `notes/adapter-ini-keys.txt` |
| **No firmware tuning parameters are shipped**: the adapters read an INI (`inifile.cpp`) with keys like `verify_level`, `enroll_score_threshold`, `update_template_*`, `fast_verify`; the package contains no INI, so defaults apply. So Windows does *not* lower the firmware's match threshold on this device. | cab contents; `.data` defaults are 0 on disk |

Consequence: the matcher accuracy the user sees on Linux is the **same firmware matcher
Windows uses**. The remaining levers are enrollment quality, capture timing, retry policy
and the unknown effect of the init/config commands (§6, §7).

---

## 2. Where the driver came from

| Source | File | SHA-256 |
|---|---|---|
| ASUS RC71L support page, "FOCAL Fingerprint Driver V3.5.7911.4780" (2024-09-30) — Inno Setup EXE | `Fingerprint_WBF_USB_ROG_Focal_Z_V3.5.7911.4780_40146_1.exe` | `1eadb931dad536cf76cf843cfd51481aca214fbdd88e86cb9c67050d88e77881` (matches ASUS's listing) |
| Microsoft Update Catalog, "FocalTech Electronics Co.,Ltd - Biometric - 3.5.7911.4780" (same build, plain `.cab`) | `24d10bbc-7d98-44d3-be90-7bb7e8c77428_3028c4f2e9382b1992cab198512d88fd24689cf9.cab` | see `driver/SHA256SUMS` for the extracted files |

The `.cab` was used (the Inno EXE is not readable by `innoextract` 1.9). Catalog download
dialog: `POST https://www.catalog.update.microsoft.com/DownloadDialog.aspx` with
`updateIDs=[{"size":0,"languages":"","uidInfo":"<id>","updateID":"<id>"}]` → the URL is in the
`downloadInformation[0].files[0].url` line of the response. The ASUS driver-list API used to
find the newest version is `https://rog.asus.com/support/webapi/ProductV2/GetPDDrivers?website=us&model=rog-ally-2023&pdid=0&m1id=23629&mode=&cpu=&osid=52&active=&LevelTagId=221567&systemCode=rog`.

Files (`driver/`, git-ignored; keep locally for continued analysis):

| File | Role |
|---|---|
| `FtWbioDriverUmdf.dll` | UMDF 2.15 sensor driver over WinUSB — **all USB I/O**, framing, power management, capture thread |
| `ftSecureSensorAdapter.dll` | WBF sensor adapter for the **Secure** config (Windows Hello) |
| `ftSecureEngineAdapter.dll` | WBF engine adapter, Secure config — match-on-chip entry points only |
| `ftSecureStorageAdapter.dll` | WBF storage adapter, Secure config |
| `ftWbioEngineAdapter.dll` / `ftWbioStorageAdapter.dll` | Legacy "Basic" config adapters — **host-side algorithm**, dumps raw images to `C:\Focal_FPData` |
| `focalFpSrvcDeamon.exe`, `FocalFpEventLog.dll` | vendor service / event log resources |
| `FtWbioDriverUmdf.inf`, `ftwbiodriverumdf.cat` | INF + signature |

---

## 3. Windows driver architecture (as registered by the INF)

```
Windows Hello  ──►  WbioSrvc  ──► [Config 1: Secure, SensorMode=2, SecureFingerprint=1]
                                ftSecureEngineAdapter.dll  (match-on-chip entry points)
                                ftSecureSensorAdapter.dll  (IOCTLs to the UMDF driver)
                                ftSecureStorageAdapter.dll (GUID ↔ on-sensor template id)
                                        │ DeviceIoControl (IOCTL_BIOMETRIC_*)
                                        ▼
                                FtWbioDriverUmdf.dll (user-mode, WinUSB)
                                        │ bulk OUT/IN, framing 02|len|cmd|payload|xor
                                        ▼
                                USB 2808:a753  = STM32 MCU ("SC", secure chip, "Mkey") + FT93xx capacitive IC
                                                  firmware does enroll/identify/template storage

Legacy WinBio apps ──► [Config 0: SensorMode=1] ftWbioEngineAdapter.dll + MS WinBioSensorAdapter.dll
                                → raw image capture (IOCTL_BIOMETRIC_CAPTURE_DATA), host-side
                                  focal_algo_* (the `capacitive_recognition` library code is linked
                                  into FtWbioDriverUmdf.dll as well; its debug strings have no
                                  code xrefs → dead-stripped/table-registered)
```

Source paths embedded in the binaries: `D:\Repository\FocaltechSVN\moc\project\asus\moc_driver\…`
(UMDF driver — a "moc" = match-on-chip project) and
`D:\FT_Proj\Dynabook\Adapter\trunk\Secure world\Secure world\adapters\…` (adapters).

Capture requests carry a vendor 0x20-byte header (`CBiometricDevice::OnCaptureData`, 0x180001528):
purpose byte at +4 must be one of 1 (verify), 2 (identify), 4 (enroll-for-verification), 16 (vendor) or
0x80 (bitmask `0x10116`); format words at +6/+8 must be `0x1b`/`0x401` (vendor "intrinsic" format,
i.e. no raw image leaves the module); data type at +0x1c must be in {1, 2, 8, 32, 64, 0x80}.
Windows Hello uses `IOCTL_BIOMETRIC_CAPTURE_ENCRYPTED_DATA` (handler at 0x18000baf7).

---

## 4. Wire protocol and command set

Framing (identical in `FtWbioDriverUmdf!ff_sc_WriteData` at 0x1800058cc and libfprint's
`focaltech_moc_compose_cmd`):

```
offset 0: 0x02            magic
offset 1: len_lo          = payload_len + 1
offset 2: len_hi
offset 3: cmd
offset 4: payload…
last:     XOR of bytes 1..(end of payload)      (bcc)
```

Commands **named in the Windows driver** (function → cmd; `notes/umdf-command-table.txt`):

| cmd | Windows function | payload | libfprint | notes |
|---|---|---|---|---|
| `0x30` | `ff_sc_GetSCFirmwareVersion` | – | – | |
| `0x32` | `ff_sc_SetupBootLoaderMode` | – | – | firmware update path |
| `0x34` | `ff_sc_query_st_status` | – | – | STM status |
| `0x35` | `ff_sc_config_power_mode` | `0x46 …` (rsi+2 bytes) | – | sleep / wait-touch / wait-leave / gesture modes |
| `0x37` | `ff_sc_AntiMistouch` | 3 bytes, first `0x02` ("ATC disable") | – | anti false-touch |
| `0x3d`,`0x3f` | `ff_sc_GetSCUID` | – | – | |
| `0x40` | `ff_sc_GetMkeysStateFromST` | – | – | |
| `0x80` | `ff_sc_ReadData` ("read app info") | 2 bytes | `0x80 02` (1 byte) | finger status byte lives at app-info offset `0xc3`; value `0x01` = finger present (same as libfprint) |
| `0x82` | `ff_sc_CustomDataWrite` / `ff_sc_Sensor_Initial` / "Enter fdt mode" | 0 or `0x74 …` | `0x82 78` ("release finger") | generic config write; the payload probably selects a sub-function **(inference)** |
| `0x84` | `ff_sc_ReadSfr` | 1 | – | |
| `0x85` | (unnamed, 0x18000747b region) | | – | |
| `0x87` | `ff_sc_WriteInfo` | 3 | – | |
| `0x8b` | `ff_sc_ReadSram` | r14+3 | – | |
| `0xa0`,`0xa1` | `onConnectSecure` | `0xa0`: 100 bytes copied from the adapter's IOCTL input (108 bytes total); reply read is `0x496 + n` bytes; then `0xa1` | – | secure-channel handshake (adapter strings: "Mkey" = master key, "Main key recover failed") **(exact payload meaning untraced)** |
| `0xa3` | capture thread (0x18000d994) | | `0xa3` commit template | same |
| `0xa6` | `ff_sc_GetImageStateFromDev` | – | `0xa6` capture | same |
| `0xad` | `OnSensorActive` (0x18000ae7c) | out: 1 byte | – | "FW finger enroll: %d" = enrolled-finger count in firmware; driver checks it against its own count ("Enrolled numbers are inconsistent") |
| `0xd2` | `ff_sc_setLogLevel` | 2 | – | |
| `0xa5`,`0xa8`,`0xa9`,`0xaa`,`0xab`,`0xaf` | not attributed statically (sent via the parameter-block writer `ff_sc_DataWrite` or the passthrough `ff_sc_WriteReadData`) | | enroll-times, delete, start-enroll, identify, enrolled list/info | `0xaa` also appears as a *firmware-update* command code in `OnAppUpdateFw` — context-dependent |

Sensor response codes (from `ftSecureSensorAdapter.dll`'s status→message table,
`notes/adapter-status-codes.txt`): `0x04` success, `0x15` args error, `0x80` timeout,
`0xa4` invalid master key, `0xb5` invalid cmd and master key, `0xe0` invalid cmd,
`0xe1` low-level transfer error. libfprint treats `0x05` as "device data full" (start-enroll).

Power management is a big part of the Windows driver: `DeviceIdleEnabled`,
`DefaultIdleTimeout=10000` (INF), "switch to 'FF_POWER_MODE_DEEP_SLEEP' mode", the driver waits
up to 20×100 ms for "D0 has exit" after wake, and brackets every capture with
"stop idle"/"resume idle". libfprint does none of this.

---

## 5. Adapter tuning parameters (INI, `inifile.cpp`)

`ftSecureSensorAdapter.dll` / `ftSecureEngineAdapter.dll` read `[ALGORITHM]`, `[FEATURE]`,
`[DIAGNOSIS]` sections (full list in `notes/adapter-ini-keys.txt`):

`algorithm_max_templates`, `enroll_max_templates`, `enroll_score_threshold`,
`enroll_delta_threshold`, `enroll_angle_threshold`, `enroll_duplicate_area_check_enable`,
`verify_level`, `verify_quality_score`, `image_quality_score`, `get_image_retry`,
`update_level`, `update_template_threshold`, `update_template_area_threshold`,
`update_template_outside_enable`, `template_buffer_enable`, `fast_verify`,
`quickly_verify_enable`, `iRescanTimes`, `unique_finger`, `non_finger_for_enroll/verify`,
`dirty_finger_enable/quality/cond`, `improve_level`, `enrollment_tips_enable`, `log_level`.

**No INI is shipped**, and the on-disk defaults in the adapter's `.data` are 0, so on a stock
Windows install these are defaults/zero → Windows does not tune the firmware matcher on
this device. (How the values reach the sensor when set was not traced: the engine adapter's
`EngineAdapterSetEnrollmentParameters` / `ControlUnit` path forwards vendor data to the
driver's parameter-block writer.)

---

## 6. What this means for the "lots of verify-no-match" problem

Ranked by (evidence × effort). Everything here is testable on Linux.

1. **Retry policy, not accuracy.** `fprintd-verify` re-arms after every no-match and prints
   `VerifyNoMatch` each time, so one successful login preceded by 3 misses shows as 3
   "mismatches". Windows hides the same misses behind `iRescanTimes`/Hello's re-prompt.
   *Cheap experiment:* count attempts per success; compare with Windows by timing how many
   touches a Windows Hello login needs. **(inference)**
2. **Capture timing.** libfprint captures (`0xa6`) immediately when `0x80` reports a finger;
   Windows' capture thread logs "Got finger touched." then captures — any debounce there is
   untraced. *Cheap experiment:* add a 50–100 ms settle delay between finger-present and
   `0xa6` in the identify SSM and compare miss rates. **(inference)**
3. **Enrollment depth.** libfprint takes `nr_enroll_stages` from the firmware (`0xa5` →
   `enroll_times+1`) — presumably the same count Windows uses. Depth is therefore not
   tunable from our side; what *is* tunable is placement variety ("touch, shift slightly",
   the same guidance the work item gives for FT9349). Re-enrolling once with deliberate
   coverage is the best zero-code lever.
4. **Init/config commands.** `0x82 74 …` (sensor initial), `0x37 02 …` (anti-mistouch) and
   `0x35` (power mode) are sent by Windows at connect but not by libfprint. Their effect on
   match quality is unknown; they are configuration commands the Windows driver sends on
   every boot, so sending them is low-risk, but do it one at a time with the debug log on.
5. **Power state.** Windows manages idle/deep-sleep explicitly; libfprint does a USB reset
   + `0xa5` + `0x82 78` at open. If the module is dozing when `0x80`/`0xa6` arrive, the
   first capture after idle may be poor. *Experiment:* check whether misses cluster on the
   first touch after a long idle.
6. **Host-side algorithm (nuclear option).** FocalTech's own matcher (`focal_algo_*`) is in
   these DLLs; running it natively on Linux is what the `OMGrant/ft9201-libfprint` project
   did for the FT9201. Only worth it if 1–5 fail; it is a separate, large project.

### Measurement protocol (no Windows needed)

`1.94.100-3` of the package added `trace.patch`: every USB command (`>>>`) and response
(`<<<`), the capture result and the match outcome are logged at debug level. With
`G_MESSAGES_DEBUG=all` in the fprintd drop-in, `journalctl -u fprintd -f` is the Linux-side
equivalent of a USBPcap capture (timestamps included). One attempt looks like:

```
>>> 02 03 00 82 78 xx          release finger
>>> 02 02 00 80 02 xx          finger status?      <<< 02 04 00 04 01 xx   (01 = present)
>>> 02 02 00 a6 xx             capture             <<< 02 05 00 04 00 nn xx  (00 = ok, nn = remain)
>>> 02 02 00 aa xx             identify            <<< 02 26 00 04 <32-byte uid> xx  or  no-match form
identify: match | no match
```

To get numbers that are not distorted by fprintd's automatic re-arm after a no-match, use
`tools/verifytest.py` (one verify call = one touch; run as root):

```
sudo python3 tools/verifytest.py 20          # verify against the first enrolled print
sudo python3 tools/verifytest.py 20 --any    # identify over all prints (what pam_fprintd does)
```

It reports per-touch `match` / `no-match` / `retry` (capture rejected) / `error` and a summary
rate. (Prints live in fprintd's root-only `StateDirectory`:
`sudo ls /var/lib/fprint/<user>/<driver>/<device-id>/<finger-id>` — no extension, e.g.
`/var/lib/fprint/<user>/focaltech_moc/0/7` for right-index.) Decision tree from the numbers:

| observation | conclusion | next step |
|---|---|---|
| `retry` dominates | placement/quality, not the matcher | better enrollment placement; try a settle delay before `0xa6` |
| true `no-match` dominates, journal shows several attempts per touch when using fprintd | fprintd re-arm loop amplifies one bad touch | driver patch: wait for finger removal after a no-match (one capture per touch, like Windows) |
| true `no-match` dominates even with one capture per touch | firmware matcher accuracy | enroll the same finger in 2–3 slots (1:N identify gets more chances); consider the host-side matcher |
| misses cluster on the first touch after idle | power-state handling | add Windows-style wake handling (`0x35` power mode / `0x82 74` init) — payloads still unknown |

---

## 7. Open questions / what would settle them

A **USBPcap trace on Windows** (enroll + 5 verifies + a cold boot) would resolve everything
that static analysis could not: the exact command sequence of the secure capture thread, any
debounce delays (packet timestamps), whether a config command precedes identify, and the
rescan behaviour. Procedure: install USBPcap + Wireshark on Windows, capture the root hub
the reader is on (`2808:a753`), perform the actions, save `.pcapng`, analyze on Linux
(`tshark -r x.pcapng -Y "usb.idVendor==0x2808"` or a small script). I can analyze a
`.pcapng` if you provide one.

Unresolved from this pass:
- the identify/enroll command sequence in the UMDF capture thread (functions around
  `0x18000d5b4`, `0x18000d994` (sends `0xa3`), `0x18000e2d0` (`0xad`), "commit template" at
  `0x18000df57`) — commands are written into heap parameter blocks, not as register immediates;
- whether `0xa0`'s 100-byte payload is a key, a parameter block, or both;
- the adapter's algorithm-parameter transport path.

---

## 8. Root cause of the verify-no-match flakiness

A per-touch test through libfprint directly (`tools/verifytest.py`, one verify call per touch)
scored **20/20 match, 0 retries, 0 no-matches**, while `fprintd-verify` reported
`verify-no-match (done)` on the same finger minutes later. The driver's protocol trace
(`trace.patch`, no longer in the default build but kept in the repo) in the fprintd journal explained it:

```
>>> 02 00 01 aa ab                       identify
<<< 02 00 21 04 6b c4 25 e7 … 47 f8 10    UID 6bc4…  — not any UID fprintd has stored
uid: ([0x6b, 0xc4, …])
identify: no match                       fp_print_equal() against the gallery fails
Device reported identify result (match: (nil), …)
report_verify_status: result verify-no-match
```

and the `0xab` enrolled-list taken during a delete shows the sensor's template table:

```
active: 01 01 01 01 01 01 01 00 00 00      ← 7 templates
 6bc4…  orphan (Windows era)   ← returned above
 c0a4…  orphan (Windows era)
 9984…  orphan (Windows era)   ← returned in another verify
 82e2…  enrolled today #1
 0480…  enrolled today #2
 cd53…  left-thumb: fprintd deleted its file, sensor still has it
 ca04…  enrolled today #3 (the only one fprintd stores)
```

So the sensor recognises the finger and picks its best-matching template; whenever that is one
of the 6 stale ones, fprintd has no matching record → no-match. The per-touch test hit the
current template 20/20 with deliberate, centred touches; fprintd-verify's looser touches let
older templates win. This also explains why re-enrolling seemed to make things worse.

### Why deletes never reach the sensor

`focaltech_moc_delete_print` runs: `0xaf 00` (get user-id table) → `0xab` (list) → `0xaf 01 …`
(set table) → `BY_UID` → `BY_USER_INFO`. On this firmware both `0xaf` forms answer `0x09`
(unsupported), which the driver takes as "empty table". The `BY_UID` state then looks the
print's UID up **only in that table**, misses, and falls through to `BY_USER_INFO`, which
searches the (empty) username/finger table, misses, and calls
`fpi_device_delete_complete(NULL)` — success. No `0xa8` (delete by UID) is ever sent; the
journal confirms: every fprintd delete shows `Device reported delete completion (error: none)`
with no `a8` on the wire, and `file_storage_print_data_delete(): unlink(…) Success`.

### Fix (delete-fix.patch, 1.94.100-4)

- `focaltech_moc_get_enrolled_info_item` also matches the UIDs learned from the `0xab` list
  (recorded even when the `0xaf` table is unavailable), so `BY_UID` finds the slot and sends
  `0xa8 <uid32>`;
- a delete that sent nothing now completes with `FP_DEVICE_ERROR_DATA_NOT_FOUND` instead of
  a silent success (`delete_by_uid_sent` flag in the driver's private struct);
- the list callback no longer fills an empty user id for prints found via the fallback.

### Cleanup procedure

```
sudo pacman -U libfprint-focaltech-ft9769-1.94.100-4-x86_64.pkg.tar.zst
sudo systemctl restart fprintd
sudo python3 tools/sensor-templates.py            # see sensor vs fprintd store
fprintd-delete "$USER"                            # removes fprintd's record (now also deletes on the sensor)
sudo python3 tools/sensor-templates.py --clear     # wipe the remaining (Windows-era) templates
fprintd-enroll                                     # once, with varied placement
sudo python3 tools/verifytest.py 20 && fprintd-verify
```

From then on, re-enrolling via `fprintd-enroll` deletes the old template properly. If a
`verify-no-match` ever reappears, run `tools/sensor-templates.py` first: orphans on the sensor
are the first thing to rule out.

### Retry messages (retry-msgs.patch, 1.94.100-5)

The sensor's capture-error code is guidance, and the trace of a successful enrollment shows
code 6 firing every third touch (`ok ok 6 ok ok 6 …`): *no movement since the last capture,
shift the finger* — not "not centered". The driver used to report every non-zero code as
`FP_DEVICE_RETRY_CENTER_FINGER`. It now maps per code; the user-visible text is fprintd's
(stock) wording for the matching retry, e.g. for a press sensor in the PAM module:

| sensor code | libfprint retry | fprintd result name | PAM text |
|---|---|---|---|
| 3/4 left/right, 2 too little area | `CENTER_FINGER` | `*-finger-not-centered` | Your finger was not centered, try touching the sensor again |
| 6 no movement (enroll), 5 non-finger | `REMOVE_FINGER` | `*-remove-and-retry` | Remove your finger, and try touching the sensor again |
| 1 quality, 7 other | `GENERAL` | `*-retry-scan` | Place your finger on the reader again |

libfprint has no retry code whose stock text says "shift your finger"; that wording would
need a patched fprintd (`pam/fingerprint-strings.h`; desktop UIs carry their own strings keyed
on the same names).

---

## 9. Tools and how to continue

`tools/pere.py` is a small pefile+capstone helper written for this analysis
(needs `python-capstone` and `python-pefile`; on this machine capstone was unpacked from the
repo package into `/tmp` without root). It indexes functions from call targets/exports/vtables
(a plain linear sweep of `.text` desyncs in these binaries) and supports:

```
python3 tools/pere.py driver/FtWbioDriverUmdf.dll xrefs "write cmd( 0x%02x"   # string → code refs
python3 tools/pere.py driver/FtWbioDriverUmdf.dll func2 0x1800058cc           # disassemble a function from its start
python3 tools/pere.py driver/FtWbioDriverUmdf.dll callersof 0x1800058cc 12    # call sites with context
python3 tools/pere.py driver/FtWbioDriverUmdf.dll cmdtable 0x1800058cc        # callers → cmd byte / payload
python3 tools/pere.py driver/ftSecureSensorAdapter.dll vtables               # WBF interface tables
python3 tools/pere.py driver/ftSecureSensorAdapter.dll start 0x180004d8f     # enclosing function start
```

Generated notes are in `notes/`; raw string dumps per DLL in `notes/strings-*.txt`.
