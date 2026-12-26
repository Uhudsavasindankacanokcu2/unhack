#!/bin/sh
set -eu

REPO="Uhudsavasindankacanokcu2/unhack"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac

tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
ver="${tag#v}"
asset="unhack_${ver}_${os}_${arch}.tar.gz"
base="https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/${tag}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL "${base}/${asset}" -o "${tmp}/${asset}"
curl -fsSL "${base}/SHA256SUMS" -o "${tmp}/SHA256SUMS"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$tmp" && grep " ${asset}$" SHA256SUMS | sha256sum -c -)
else
  (cd "$tmp" && grep " ${asset}$" SHA256SUMS | shasum -a 256 -c -)
fi

tar -xzf "${tmp}/${asset}" -C "$tmp"
if [ ! -w "$INSTALL_DIR" ]; then
  sudo install -m 0755 "${tmp}/unhack" "${INSTALL_DIR}/unhack"
else
  install -m 0755 "${tmp}/unhack" "${INSTALL_DIR}/unhack"
fi
echo "installed unhack ${tag} to ${INSTALL_DIR}/unhack"
