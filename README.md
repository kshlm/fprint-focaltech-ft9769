# libfprint with FocalTech FT9769 support

An Arch Linux package recipe that adds support for the FocalTech FT9769 match-on-chip
fingerprint reader (USB `2808:a753`, ASUS ROG Ally RC71L power button) to libfprint
1.94.100. It builds the signed upstream libfprint tag with a few small patches;
libfprint itself is not forked.

This is experimental: the FT9769 PID is not in upstream libfprint. Support is based on
the sibling FT9349 ESS reader, which is already handled by the same `focaltech_moc`
driver.

> **AI assistance:** this work was AI-assisted, using **GLM-5.4** as the model.

## Patches

| Patch | Purpose |
| --- | --- |
| `ft9769.patch` | Adds `2808:a753` to the `focaltech_moc` device ID table so the sensor is probed. |
| `verify-retry.patch` | Reports a rejected capture during verify/identify as a retry with the real reason (e.g. finger not centred), instead of a false "no match" plus a double completion. |
| `delete-fix.patch` | Makes deletes reach this firmware: it finds template UIDs from the `0xab` list when the `0xaf` user-ID table is unsupported, sends `0xa8`, and no longer reports success when nothing was deleted. This avoids orphan templates on the sensor causing `verify-no-match`. |
| `retry-msgs.patch` | Maps the sensor's capture-error codes to fitting retry messages. Code 6 ("no movement between enrollment captures", i.e. *shift your finger*) used to be reported as "finger not centred"; it now asks to lift and touch again. Left/right and too-short keep "not centred"; quality/other become a generic retry. |
| `trace.patch` | Optional debug-only protocol trace (`G_MESSAGES_DEBUG=all`). Kept for the investigation, but **not** applied by `PKGBUILD` and not part of the default package. |

The investigation that found the delete/orphan-template issue, including the Windows
driver analysis and per-touch measurements, is in [`investigation/README.md`](investigation/README.md).
`tools/` contains helpers for listing/clearing sensor templates and running a one-touch-
per-attempt verify test.

## Build and install

The upstream git source is PGP-signed, so import the key once:

```sh
gpg --recv-keys D4C501DA48EB797A081750939449C2F50996635F
makepkg -si
sudo systemctl restart fprintd
fprintd-enroll
fprintd-verify
```

The package `provides`/`conflicts` with `libfprint`, so it replaces the distro libfprint.
`libfprint/` is a local bare mirror of upstream used during the investigation, and
`*.pkg.tar.zst` files are local build artifacts; neither is tracked in git.

For cleanup after Windows Hello enrollment or stale templates, see the cleanup procedure
in [`investigation/README.md`](investigation/README.md#cleanup-procedure).

## License

LGPL-2.1-or-later, the same license as upstream libfprint. The full license text is in
[`LICENSE`](LICENSE), copied from libfprint's `COPYING`.
