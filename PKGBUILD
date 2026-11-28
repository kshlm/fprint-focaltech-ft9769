# Upstream libfprint + one line in the focaltech_moc ID table so the
# FocalTech FT9769 ESS reader (USB 2808:a753, ASUS ROG Ally) is probed.
# Experimental: the ID is not in upstream libfprint (see work item #644, where
# the sibling FT9349 ESS was confirmed to work with this driver the same way).
#
# verify-retry.patch fixes an upstream driver bug: a rejected capture during
# verify/identify was reported as "no match" instead of a retry (and double-
# completed the action). With it, fprintd-verify shows the real reason
# (e.g. finger not centered) and retries, like enroll already does.
#
# delete-fix.patch: on this firmware the 0xaf user-id table is unsupported
# (sensor answers 0x09), so the driver never sent the delete-by-uid command
# and reported success anyway -- fprintd dropped its record while the template
# stayed on the sensor. Left-behind templates then win the 1:N identify and
# show up as "verify-no-match". See investigation/README.md section 8.
#
# retry-msgs.patch maps the sensor's capture-error codes to fitting retry
# messages. Code 6 ("no movement between enrollment captures") used to be
# reported as "finger not centered"; it now asks to lift and touch again.
#
# Based on the Arch Linux libfprint PKGBUILD by:
#   Maintainer: Jan Alexander Steffens (heftig) <heftig@archlinux.org>
#   Contributor: Tom Gundersen <teg@jklm.no>
#   Contributor: Thomas Baechler <thomas@archlinux.org>
#
# The git source is PGP-signed; import the signing key once before building:
#   gpg --recv-keys D4C501DA48EB797A081750939449C2F50996635F

pkgname=libfprint-focaltech-ft9769
pkgver=1.94.100
pkgrel=5
pkgdesc="Library for fingerprint readers (with FocalTech FT9769 / ASUS ROG Ally support)"
url="https://fprint.freedesktop.org/"
arch=(x86_64)
license=(LGPL-2.1-or-later)
depends=(
  libgcc
  glib2
  glibc
  libgudev
  libgusb
  openssl
  pixman
)
makedepends=(
  git
  glib2-devel
  gobject-introspection
  gtk-doc
  meson
  python-cairo
  python-gobject
  systemd
)
checkdepends=(
  cairo
  umockdev
)
provides=("libfprint=$pkgver-$pkgrel" libfprint-2.so)
conflicts=(libfprint)
groups=(fprint)
source=("git+https://gitlab.freedesktop.org/libfprint/libfprint.git?signed#tag=v$pkgver"
        "ft9769.patch"
        "verify-retry.patch"
        "delete-fix.patch"
        "retry-msgs.patch")
b2sums=('56cbe62a6d4b98d1de90f45bae8de605418802d1b4d8d5dc55a8557a65045b115df51daf8385decdebd8aea79c86103467d5a327cbd461030d450f0e15466d08'
        '9e93191d9a3cd434672671230f25fb0bb96684c2086bf9f12679ee61e343ab6e6c150737617bdb8ed1484f898f0bdb25d11b80a00d1c7911643e5a3e1104fc33'
        'b29f0363104ce53d5d82d403dfd4b1b7f3e15273d73de60cdc2e2aa9148b388a304322754f24ade728d278f67d6bb84e4e58feff0e688fae26526a4ab9894bf2'
        'b7d268921e5e124e799575ba9a2cfa049a8c5d1d0fa004b5593e590cc0e0b884e27ee61c310b403564eeba79db11f333c4442114c4c181039d80f31918ac9f39'
        '96d4b40043f3aff1e88d897154d96c952f950dcc31fa4bcfb094d003f099356a84eebd20c8b7023294b864b8642a4c6f5b1bfe39e29a0b1ffbbc65c5ec0fb403')
validpgpkeys=(
  D4C501DA48EB797A081750939449C2F50996635F # Marco Trevisan (Treviño) <mail@3v1n0.net>
)

prepare() {
  cd libfprint
  patch -Np1 -i "$srcdir/ft9769.patch"
  patch -Np1 -i "$srcdir/verify-retry.patch"
  patch -Np1 -i "$srcdir/delete-fix.patch"
  patch -Np1 -i "$srcdir/retry-msgs.patch"
}

build() {
  local meson_options=(
    # Add virtual drivers for integration tests (e.g. in fprintd)
    -D drivers=all

    -D installed-tests=false
  )

  arch-meson libfprint build "${meson_options[@]}"
  meson compile -C build
}

check() {
  meson test -C build --print-errorlogs
}

package() {
  meson install -C build --destdir "$pkgdir"
}

# vim:set sw=2 sts=-1 et:
