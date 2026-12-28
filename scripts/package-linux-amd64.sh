#!/usr/bin/env bash
# Build linux/amd64 dodo-server via Docker and pack a systemd install tarball.
#
# Usage (from repo root, any host with Docker/buildx):
#   ./scripts/package-linux-amd64.sh
#   DODO_PACKAGE_DISTRO=debian ./scripts/package-linux-amd64.sh
#
# Output:
#   dist/dodo-server-linux-x86_64-<version>.tar.gz
#
# Unpack on the server:
#   tar xzf dodo-server-linux-x86_64-*.tar.gz
#   cd dodo-server-linux-x86_64-*
#   sudo ./install.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DISTRO="${DODO_PACKAGE_DISTRO:-alma}" # alma | debian
PLATFORM="${DODO_PACKAGE_PLATFORM:-linux/amd64}"
OUT_DIR="${DODO_PACKAGE_OUT:-${ROOT}/dist}"
# shellcheck source=lib/git-version.sh
source "${ROOT}/scripts/lib/git-version.sh"
dodo_load_git_version
VERSION="${DODO_PACKAGE_VERSION:-${DODO_VERSION}}"

case "${DISTRO}" in
  alma|almalinux|alma9)
    DOCKERFILE="deploy/docker/Dockerfile.almalinux9"
    IMAGE_TAG="dodo-server:pack-alma9-amd64"
    DISTRO_LABEL="almalinux9"
    ;;
  debian|bookworm)
    DOCKERFILE="deploy/docker/Dockerfile.debian"
    IMAGE_TAG="dodo-server:pack-debian-amd64"
    DISTRO_LABEL="debian-bookworm"
    ;;
  *)
    echo "error: unknown DODO_PACKAGE_DISTRO=${DISTRO} (want alma|debian)" >&2
    exit 1
    ;;
esac
if [[ -n "${DODO_DOCKERFILE:-}" ]]; then
  DOCKERFILE="${DODO_DOCKERFILE}"
fi

if ! command -v docker >/dev/null; then
  echo "error: docker required" >&2
  exit 1
fi

PKG_NAME="dodo-server-linux-x86_64-${VERSION}"
STAGING="${OUT_DIR}/${PKG_NAME}"
TAR="${OUT_DIR}/${PKG_NAME}.tar.gz"

echo "==> build ${PLATFORM} image (${DISTRO_LABEL}) version=${VERSION}"
docker buildx build \
  --platform "${PLATFORM}" \
  -f "${DOCKERFILE}" \
  -t "${IMAGE_TAG}" \
  --build-arg "DODO_GIT_SHA=${DODO_GIT_SHA}" \
  --build-arg "DODO_GIT_DIRTY=${DODO_GIT_DIRTY}" \
  --load \
  .

echo "==> extract binary"
rm -rf "${STAGING}"
mkdir -p "${STAGING}/bin" "${STAGING}/deploy/linux"
CID="$(docker create --platform "${PLATFORM}" "${IMAGE_TAG}")"
cleanup_cid() { docker rm -f "${CID}" >/dev/null 2>&1 || true; }
trap cleanup_cid EXIT
docker cp "${CID}:/usr/local/bin/dodo-server" "${STAGING}/bin/dodo-server"
cleanup_cid
trap - EXIT
chmod 0755 "${STAGING}/bin/dodo-server"

if command -v file >/dev/null; then
  file "${STAGING}/bin/dodo-server" | tee "${STAGING}/bin/dodo-server.file.txt"
  if ! file "${STAGING}/bin/dodo-server" | grep -qiE 'ELF.*(x86-64|x86_64|AMD64|Intel 80386)'; then
    echo "warn: binary may not be linux x86_64 — check buildx/qemu setup" >&2
  fi
fi

cp deploy/linux/99-dodo-plus.conf "${STAGING}/deploy/linux/"
cp deploy/linux/install-server.sh "${STAGING}/deploy/linux/"
cp deploy/linux/upgrade-server.sh "${STAGING}/deploy/linux/"
cp deploy/linux/dodo-server.service "${STAGING}/deploy/linux/"
cp deploy/linux/server.example.yaml "${STAGING}/deploy/linux/"
# Also at package root so it's obvious after unpack (and survives path mistakes).
cp deploy/linux/server.example.yaml "${STAGING}/server.example.yaml"
cp deploy/linux/dodo-server.service "${STAGING}/dodo-server.service"
chmod 0755 "${STAGING}/deploy/linux/install-server.sh" "${STAGING}/deploy/linux/upgrade-server.sh"
if [[ -f scripts/issue-client-profile.sh ]]; then
  mkdir -p "${STAGING}/scripts"
  cp scripts/issue-client-profile.sh "${STAGING}/scripts/"
  chmod 0755 "${STAGING}/scripts/issue-client-profile.sh"
fi

cat > "${STAGING}/install.sh" <<'EOF'
#!/usr/bin/env bash
# Install from this package onto AlmaLinux 9 / Debian (systemd).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export DODO_SERVER_BIN="${DODO_SERVER_BIN:-${HERE}/bin/dodo-server}"
for f in \
  "${HERE}/bin/dodo-server" \
  "${HERE}/deploy/linux/99-dodo-plus.conf" \
  "${HERE}/deploy/linux/install-server.sh" \
  "${HERE}/deploy/linux/server.example.yaml" \
  "${HERE}/deploy/linux/dodo-server.service"
do
  if [[ ! -e "$f" ]]; then
    echo "error: package incomplete, missing $f" >&2
    echo "hint: re-run ./scripts/package-linux-amd64.sh and copy the new tar" >&2
    ls -laR "${HERE}" >&2 || true
    exit 1
  fi
done
exec "${HERE}/deploy/linux/install-server.sh" "$@"
EOF
chmod 0755 "${STAGING}/install.sh"

cat > "${STAGING}/upgrade.sh" <<'EOF'
#!/usr/bin/env bash
# Disconnect-safe atomic upgrade of an existing dodo-server deployment.
# Pass `--detach` when running over an SSH session that may drop on restart.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export DODO_SERVER_BIN="${DODO_SERVER_BIN:-${HERE}/bin/dodo-server}"
for f in \
  "${HERE}/bin/dodo-server" \
  "${HERE}/deploy/linux/99-dodo-plus.conf" \
  "${HERE}/deploy/linux/upgrade-server.sh"
do
  if [[ ! -e "$f" ]]; then
    echo "error: package incomplete, missing $f" >&2
    exit 1
  fi
done
exec "${HERE}/deploy/linux/upgrade-server.sh" "$@"
EOF
chmod 0755 "${STAGING}/upgrade.sh"

cat > "${STAGING}/README.md" <<EOF
# ${PKG_NAME}

linux/amd64 \`dodo-server\` + systemd install helpers (${DISTRO_LABEL} glibc build).

## Install

\`\`\`bash
sudo ./install.sh
# place TLS material:
#   /etc/dodo-plus/certs/server.crt
#   /etc/dodo-plus/certs/server.key
# edit /etc/dodo-plus/server.yaml (auth.tokens / users)
sudo systemctl start dodo-server
echo health | socat - UNIX-CONNECT:/run/dodo-plus/server-admin.sock
\`\`\`

Or: \`sudo DODO_SERVER_BIN=\$PWD/bin/dodo-server ./deploy/linux/install-server.sh\`

See upstream docs: \`docs/prod-tls.md\`, \`docs/production-server.md\`.

## Issue client profiles (ovpn-like)

On a build host / the server (with \`dodo-server\` binary):

\`\`\`bash
DODO_PASSWORD='change-me-strong-password' dodo-server --profile /etc/dodo-plus/server.yaml \\
  --add-user --username alice \\
  --issue-client-profile --remote vpn.example.com:443 \\
  --ca /etc/dodo-plus/certs/ca.crt -o alice.dodo.yaml
chmod 0600 alice.dodo.yaml
\`\`\`

Ship \`alice.dodo.yaml\` to the user; App → Import profile → Login → Connect.
EOF

echo "${VERSION}" > "${STAGING}/VERSION"
echo "${DODO_GIT_SHA}" > "${STAGING}/GIT_SHA"
echo "${DODO_GIT_DIRTY}" > "${STAGING}/GIT_DIRTY"
echo "${DISTRO_LABEL}" > "${STAGING}/DISTRO"
echo "${PLATFORM}" > "${STAGING}/PLATFORM"

mkdir -p "${OUT_DIR}"
rm -f "${TAR}"
# Avoid macOS xattrs (LIBARCHIVE.xattr.com.apple.provenance) that GNU tar warns about.
export COPYFILE_DISABLE=1
export COPY_EXTENDED_ATTRIBUTES_DISABLE=1
if tar --help 2>&1 | grep -q -- '--no-xattrs'; then
  tar --no-xattrs -C "${OUT_DIR}" -czf "${TAR}" "${PKG_NAME}"
elif tar -c --format=ustar -f /dev/null </dev/null 2>/dev/null; then
  # BSD tar: COPYFILE_DISABLE is enough; prefer ustar for Linux GNU tar friends.
  tar -C "${OUT_DIR}" --format=ustar -czf "${TAR}" "${PKG_NAME}"
else
  tar -C "${OUT_DIR}" -czf "${TAR}" "${PKG_NAME}"
fi
rm -rf "${STAGING}"

BYTES="$(wc -c < "${TAR}" | tr -d ' ')"
echo "ok: ${TAR} (${BYTES} bytes)"
echo "    unpack: tar xzf ${TAR} && cd ${PKG_NAME} && sudo ./install.sh"
