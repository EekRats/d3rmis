#!/usr/bin/env bash
# Build and install d3rmis (CLI + GUI) with desktop integration:
# app-menu entry, icon, .d3r file type, and a Nautilus right-click script.
#
#   ./install.sh                 install for the current user (~/.local)
#   ./install.sh --system        install for all users (/usr/local, uses sudo)
#   ./install.sh --uninstall     remove a user install (add --system for system)
#   ./install.sh --no-build      install already-built binaries from target/release
#
# DESTDIR=/some/dir stages the install there (for packaging); caches are not
# refreshed in that case.
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

scope=user
action=install
build=1
for arg in "$@"; do
    case "$arg" in
        --system) scope=system ;;
        --uninstall) action=uninstall ;;
        --no-build) build=0 ;;
        -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $arg (see --help)" >&2; exit 2 ;;
    esac
done

if [[ $scope == user ]]; then
    bindir="$HOME/.local/bin"
    datadir="${XDG_DATA_HOME:-$HOME/.local/share}"
    sudo=()
else
    bindir=/usr/local/bin
    datadir=/usr/local/share
    sudo=()
    [[ $EUID -ne 0 && -z ${DESTDIR:-} ]] && sudo=(sudo)
fi
dest="${DESTDIR:-}"
sizes=(16 24 32 48 64 128 256 512)

files=(
    "$bindir/d3rmis"
    "$bindir/d3rmis-gui"
    "$datadir/applications/d3rmis.desktop"
    "$datadir/mime/packages/d3rmis.xml"
    "$datadir/icons/hicolor/scalable/apps/d3rmis.svg"
)
for s in "${sizes[@]}"; do files+=("$datadir/icons/hicolor/${s}x${s}/apps/d3rmis.png"); done
nautilus_script="$datadir/nautilus/scripts/d3rmis"

refresh_caches() {
    [[ -n $dest ]] && return 0
    command -v update-mime-database >/dev/null && "${sudo[@]}" update-mime-database "$datadir/mime" || true
    command -v update-desktop-database >/dev/null && "${sudo[@]}" update-desktop-database -q "$datadir/applications" || true
    command -v gtk-update-icon-cache >/dev/null && "${sudo[@]}" gtk-update-icon-cache -q -t -f "$datadir/icons/hicolor" 2>/dev/null || true
}

if [[ $action == uninstall ]]; then
    for f in "${files[@]}" "$nautilus_script"; do
        if [[ -e $dest$f ]]; then
            "${sudo[@]}" rm -f -- "$dest$f"
            echo "removed $dest$f"
        fi
    done
    refresh_caches
    echo "d3rmis uninstalled."
    exit 0
fi

if [[ $build == 1 ]]; then
    if [[ $EUID -eq 0 ]]; then
        echo "refusing to build as root: run as your user (sudo is used only to copy files)" >&2
        exit 1
    fi
    cargo=$(command -v cargo || echo "$HOME/.cargo/bin/cargo")
    if [[ ! -x $cargo ]]; then
        echo "cargo not found: install Rust from https://rustup.rs" >&2
        exit 1
    fi
    "$cargo" build --release --locked --workspace
fi
for b in d3rmis d3rmis-gui; do
    if [[ ! -x target/release/$b ]]; then
        echo "target/release/$b is missing: run without --no-build" >&2
        exit 1
    fi
done

put() { # put MODE SRC DST
    "${sudo[@]}" install -D -m "$1" -- "$2" "$dest$3"
}

put 755 target/release/d3rmis "$bindir/d3rmis"
put 755 target/release/d3rmis-gui "$bindir/d3rmis-gui"
put 644 packaging/d3rmis.svg "$datadir/icons/hicolor/scalable/apps/d3rmis.svg"
for s in "${sizes[@]}"; do
    put 644 "packaging/icons/d3rmis-$s.png" "$datadir/icons/hicolor/${s}x${s}/apps/d3rmis.png"
done
put 644 packaging/d3rmis-mime.xml "$datadir/mime/packages/d3rmis.xml"

# Desktop entry with the absolute binary path, so the launcher works even when
# the session's PATH lacks the install directory.
case "$bindir" in *[\"\`\$\\]*) echo "install path contains characters a .desktop Exec line cannot quote: $bindir" >&2; exit 1 ;; esac
tmp=$(mktemp --suffix=.desktop)
trap 'rm -f "$tmp"' EXIT
sed "s|@BINDIR@|$bindir|g" packaging/d3rmis.desktop.in > "$tmp"
if command -v desktop-file-validate >/dev/null; then desktop-file-validate "$tmp"; fi
put 644 "$tmp" "$datadir/applications/d3rmis.desktop"

# Right-click > Scripts > d3rmis in Nautilus (per-user feature).
if [[ $scope == user ]] && command -v nautilus >/dev/null; then
    cat > "$tmp" <<EOF
#!/bin/sh
# Open the first selected file in d3rmis.
first=\$(printf '%s' "\$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS" | head -n 1)
[ -n "\$first" ] && exec "$bindir/d3rmis-gui" "\$first"
exec "$bindir/d3rmis-gui"
EOF
    put 755 "$tmp" "$nautilus_script"
fi

refresh_caches

echo
echo "d3rmis installed ($scope):"
echo "  $bindir/d3rmis, $bindir/d3rmis-gui"
echo "  app menu entry, icon, and .d3r file type"
[[ $scope == user ]] && command -v nautilus >/dev/null && echo "  Nautilus: right-click a file > Scripts > d3rmis"
case ":$PATH:" in *":$bindir:"*) ;; *) echo "note: $bindir is not on your PATH (needed only for the CLI)" ;; esac
