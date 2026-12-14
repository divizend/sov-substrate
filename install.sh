#!/bin/sh
# sov installer for macOS and Linux. No administrator rights needed: everything goes
# into your home folder. It installs Node.js (from nodejs.org, checksum verified) only
# if you don't have version 22 or newer, downloads sov, and starts it.
set -eu
APP="${SOV_APP:-$HOME/.sov-app}"; BIN="$HOME/.local/bin"
SOURCE="${SOV_SOURCE:-https://codeload.github.com/divizend/sov-substrate/tar.gz/refs/heads/main}"
NODE_VERSION=v22.24.0
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
fetch() { if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"; else wget -qO "$2" "$1"; fi; }
mkdir -p "$APP" "$BIN"

NODE=""
if command -v node >/dev/null 2>&1 && [ "$(node -p 'process.versions.node.split(".")[0]')" -ge 22 ]; then NODE="$(command -v node)"; fi
if [ -z "$NODE" ] && [ -x "$APP/node/bin/node" ]; then NODE="$APP/node/bin/node"; fi
if [ -z "$NODE" ]; then
  say "Getting Node.js (the engine sov runs on)…"
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) p=darwin-arm64; sum=3c50870c74752340f1413be9b5005f1b1d71dbbe8e1a890a9425568614a75b5b ;;
    Darwin-x86_64) p=darwin-x64; sum=c31d8e8e0312aa534472f9bbc08745cc00df11ec32038a29a52c34a486478741 ;;
    Linux-x86_64) p=linux-x64; sum=041b90ba23e6cdf953295aa9eb437e4eba1e161eb492d52b63c1860ae428a463 ;;
    Linux-aarch64|Linux-arm64) p=linux-arm64; sum=c43161714546e5d65752727747aa2cec49248b03429bc26d406a8c1b097cee85 ;;
    *) echo "Sorry, this computer type ($(uname -s) $(uname -m)) is not supported yet."; exit 1 ;;
  esac
  tmp="$(mktemp -d)"; f="node-$NODE_VERSION-$p.tar.gz"
  fetch "https://nodejs.org/dist/$NODE_VERSION/$f" "$tmp/$f"
  [ "$(sha256 "$tmp/$f")" = "$sum" ] || { echo "The download was damaged or tampered with. Nothing was installed."; exit 1; }
  rm -rf "$APP/node"; mkdir -p "$APP/node"; tar -xzf "$tmp/$f" -C "$APP/node" --strip-components=1; rm -rf "$tmp"
  NODE="$APP/node/bin/node"
fi

say "Getting sov…"
# A throwaway copy of main runs the verified installer: it checks every file against the commit's
# git tree and installs into $APP/versions/<commit>. From then on sov updates itself daily.
tmp="$(mktemp -d)"; fetch "$SOURCE" "$tmp/sov.tar.gz"
mkdir -p "$tmp/bootstrap"; tar -xzf "$tmp/sov.tar.gz" -C "$tmp/bootstrap" --strip-components=1
SOV_NO_AUTO_UPDATE=1 "$NODE" "$tmp/bootstrap/bin/sov" update --install "$APP"
rm -rf "$tmp" "$APP/sov"
printf '#!/bin/sh\nexec "%s" "%s/versions/$(cat "%s/current")/bin/sov" "$@"\n' "$NODE" "$APP" "$APP" > "$BIN/sov"; chmod +x "$BIN/sov"
case ":$PATH:" in *":$BIN:"*) ;; *) for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do [ -f "$rc" ] && ! grep -q '.local/bin' "$rc" && printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$rc"; done ;; esac

say "Getting the Hydra kernel (the language sov's building blocks are written in)…"
"$BIN/sov" kernel >/dev/null

say "sov is installed. Starting it now…"
if ( : < /dev/tty ) 2>/dev/null; then exec "$BIN/sov" start < /dev/tty; else exec "$BIN/sov" start; fi
