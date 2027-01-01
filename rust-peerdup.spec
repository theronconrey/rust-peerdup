# SPDX-License-Identifier: MIT
#
# Packaged per the Fedora Rust Packaging Guidelines (cargo-rpm-macros).
# https://docs.fedoraproject.org/en-US/packaging-guidelines/Rust/
#
# Vendored dependencies: an exception, on purpose. rust-peerdup is built on
# p2panda and iroh, and none of them (nor many of the crates
# they pull in) are packaged in Fedora, so the crates come from a vendor
# tarball made by packaging/vendor.sh. This is the guidelines' own vendoring
# path: %%cargo_prep -v, no %%cargo_generate_buildrequires, no -devel
# subpackage, and cargo-vendor.txt shipped so that every bundled crate gets
# a bundled(crate(NAME)) Provides. CONTRIBUTING.md, section 3, has the rest.

Name:           rust-peerdup
Version:        0.1.0
Release:        1%{?dist}
Summary:        Encrypted peer-to-peer folder sync daemon

# rust-peerdup itself is MIT. The rest is the licenses of the crates it is
# statically linked with (cargo-vendor.txt), as %%cargo_license_summary
# prints them in the build log (CI shows it too), with each AND-ed term
# listed once. Update this when Cargo.lock changes. It covers both
# binaries, so the gtk subpackage has the same tag: the gtk4 and libadwaita
# crates and what they need are MIT or already listed.
License:        MIT AND Apache-2.0 AND BSD-3-Clause AND BSL-1.0 AND CC0-1.0 AND CDLA-Permissive-2.0 AND ISC AND MPL-2.0 AND Unicode-3.0 AND Unlicense AND Zlib AND (Apache-2.0 OR BSL-1.0) AND (Apache-2.0 OR GPL-2.0-only) AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR MIT) AND (Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT) AND (BSD-2-Clause OR Apache-2.0 OR MIT) AND (BSD-3-Clause OR MIT OR Apache-2.0) AND (CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception) AND (CC0-1.0 OR MIT-0 OR Apache-2.0) AND (MIT OR Apache-2.0) AND (MIT OR Apache-2.0 OR BSD-1-Clause) AND (MIT OR Apache-2.0 OR LGPL-2.1-or-later) AND (MIT OR Apache-2.0 OR Zlib) AND (Unlicense OR MIT) AND (Zlib OR Apache-2.0 OR MIT)
URL:            https://github.com/theronconrey/rust-peerdup
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz
# Made by packaging/vendor.sh and attached to each GitHub release.
Source1:        %{url}/releases/download/v%{version}/%{name}-%{version}-vendor.tar.xz

ExclusiveArch:  %{rust_arches}

BuildRequires:  cargo-rpm-macros >= 26
BuildRequires:  systemd-rpm-macros
# Generates the man page from --help (kept ASCII; a unit test checks).
BuildRequires:  help2man
# ring (rustls, under iroh's QUIC) and blake3 compile C and assembly.
BuildRequires:  gcc
# p2panda-net's address book uses SQLite through sqlx. Link the system
# library instead of the copy libsqlite3-sys would compile
# (LIBSQLITE3_SYS_USE_PKG_CONFIG below; vendor.sh also drops its sources).
BuildRequires:  pkgconfig(sqlite3)
# The desktop app (the gtk subpackage) links the system's GTK 4 and
# libadwaita; the gtk4 and libadwaita crates are bindings only.
BuildRequires:  pkgconfig(gtk4)
BuildRequires:  pkgconfig(libadwaita-1) >= 1.4
# %%check validates the app's .desktop file and metainfo.
BuildRequires:  desktop-file-utils
BuildRequires:  appstream

# The session bus, which starts the daemon on the first CLI call.
Requires:       dbus-common
%{?systemd_requires}

%description
rust-peerdup keeps folders in sync between your machines without a central
server. Peers find each other and exchange metadata over p2panda gossip and
move file contents as content-addressed blobs over iroh, which connects
peers directly where it can and through a relay where it can't. Everything
that leaves the machine, file names included, is encrypted with per-share
keys that rotate when a member is removed.

It runs as a per-user service with a D-Bus API on the session bus, started
on demand; the rust-peerdup command drives it.

%package gtk
Summary:        Desktop app for the rust-peerdup folder sync daemon
Requires:       %{name}%{?_isa} = %{version}-%{release}
Requires:       hicolor-icon-theme

%description gtk
Peerdup's window: a GTK 4 and libadwaita app for the rust-peerdup daemon,
which it talks to over D-Bus. It is a package of its own so that the
daemon can be installed without GTK.

%prep
%autosetup -n %{name}-%{version} -p1 -a1
%cargo_prep -v vendor

%build
export LIBSQLITE3_SYS_USE_PKG_CONFIG=1
# The gtk feature adds the desktop app's binary, peerdup-gtk; the
# daemon's binary is the same without it.
%cargo_build -f gtk
%{cargo_license_summary -f gtk}
%{cargo_license -f gtk} > LICENSE.dependencies
%cargo_vendor_manifest
help2man --no-info --no-discard-stderr \
    --name="encrypted peer-to-peer folder sync daemon" \
    --output=rust-peerdup.1 target/rpm/rust-peerdup

%install
# %%cargo_install compiles again: without this, libsqlite3-sys looks for the
# bundled sources vendor.sh removed, and the build fails.
export LIBSQLITE3_SYS_USE_PKG_CONFIG=1
%cargo_install -f gtk
install -Dpm 0644 data/peerdup-gtk.1 %{buildroot}%{_mandir}/man1/peerdup-gtk.1
install -Dpm 0644 data/io.github.theronconrey.Peerdup.desktop \
    %{buildroot}%{_datadir}/applications/io.github.theronconrey.Peerdup.desktop
install -Dpm 0644 data/io.github.theronconrey.Peerdup.metainfo.xml \
    %{buildroot}%{_metainfodir}/io.github.theronconrey.Peerdup.metainfo.xml
install -Dpm 0644 data/io.github.theronconrey.Peerdup.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/io.github.theronconrey.Peerdup.svg
install -Dpm 0644 rust-peerdup.1 %{buildroot}%{_mandir}/man1/rust-peerdup.1
install -Dpm 0644 systemd/rust-peerdup.service \
    %{buildroot}%{_userunitdir}/rust-peerdup.service
install -Dpm 0644 dbus-1/io.github.theronconrey.Peerdup1.service \
    %{buildroot}%{_datadir}/dbus-1/services/io.github.theronconrey.Peerdup1.service
install -Dpm 0644 dbus-1/io.github.theronconrey.Peerdup1.xml \
    %{buildroot}%{_datadir}/dbus-1/interfaces/io.github.theronconrey.Peerdup1.xml

%check
export LIBSQLITE3_SYS_USE_PKG_CONFIG=1
%cargo_test -f gtk
desktop-file-validate \
    %{buildroot}%{_datadir}/applications/io.github.theronconrey.Peerdup.desktop
appstreamcli validate --no-net \
    %{buildroot}%{_metainfodir}/io.github.theronconrey.Peerdup.metainfo.xml

%post
%systemd_user_post rust-peerdup.service

%preun
%systemd_user_preun rust-peerdup.service

%postun
%systemd_user_postun_with_restart rust-peerdup.service

%files
%license LICENSE LICENSE.dependencies cargo-vendor.txt
%doc README.md CONTRIBUTING.md INTEGRATION_NOTES.md HISTORY.md
%{_bindir}/rust-peerdup
%{_mandir}/man1/rust-peerdup.1*
%{_userunitdir}/rust-peerdup.service
%{_datadir}/dbus-1/services/io.github.theronconrey.Peerdup1.service
%{_datadir}/dbus-1/interfaces/io.github.theronconrey.Peerdup1.xml

%files gtk
%license LICENSE LICENSE.dependencies cargo-vendor.txt
%doc README.md
%{_bindir}/peerdup-gtk
%{_mandir}/man1/peerdup-gtk.1*
%{_datadir}/applications/io.github.theronconrey.Peerdup.desktop
%{_metainfodir}/io.github.theronconrey.Peerdup.metainfo.xml
%{_datadir}/icons/hicolor/scalable/apps/io.github.theronconrey.Peerdup.svg

%changelog
* Tue Nov 24 2026 Theron Conrey <theron@conrey.org> - 0.1.0-1
- Initial package
