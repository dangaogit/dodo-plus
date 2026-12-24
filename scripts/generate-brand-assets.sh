#!/usr/bin/env bash
# Regenerate unified desktop brand assets from repo-root logo.png:
#   - deploy/macos/AppIcon.icns        (macOS app bundle & DMG icon)
#   - deploy/windows/AppIcon.ico       (Windows installer icon)
#   - crates/dodo-bridge/win_icon/AppIcon.ico (Windows PE, HWND & tray icon)
#   - crates/dodo-ui/assets/brand-64.png (in-app oxiview sidebar & menu-bar tray icon)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${ROOT}/logo.png"
OUT_ICNS="${ROOT}/deploy/macos/AppIcon.icns"
OUT_ICO="${ROOT}/deploy/windows/AppIcon.ico"
EMBED_ICO="${ROOT}/crates/dodo-bridge/win_icon/AppIcon.ico"
OUT_UI_PNG="${ROOT}/crates/dodo-ui/assets/brand-64.png"

if [[ ! -f "${SRC}" ]]; then
  echo "error: missing ${SRC}" >&2
  exit 1
fi

TMP_BASE="${HOME}/.tmp/dodo-brand-assets"
mkdir -p "${TMP_BASE}" "${ROOT}/deploy/macos" "${ROOT}/deploy/windows" "${ROOT}/crates/dodo-ui/assets" "${EMBED_ICO%/*}"
WORK_DIR="$(mktemp -d "${TMP_BASE}/run-XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

MASTER_PNG="${WORK_DIR}/master-1024.png"

python3 - "${SRC}" "${MASTER_PNG}" "${OUT_ICO}" "${OUT_UI_PNG}" <<'PY'
import io
import struct
import sys
from PIL import Image, ImageChops, ImageDraw

src_path, master_out, ico_out, ui_png_out = sys.argv[1:5]

# logo.png is 1024x1024 RGB with a circular white badge centered at (511.5, 510.0), r ~ 474.
# Apply a 4x supersampled circular alpha mask so corners are truly transparent on dark & light UIs.
src = Image.open(src_path).convert("RGBA")
w, h = src.size
ss = 4
mask_hi = Image.new("L", (w * ss, h * ss), 0)
draw = ImageDraw.Draw(mask_hi)
cx, cy, r = 511.5 * ss, 510.0 * ss, 473.5 * ss
draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=255)
alpha = mask_hi.resize((w, h), Image.Resampling.LANCZOS)

master = src.copy()
master.putalpha(alpha)

# Subtle 1px inner border ring so the white disc remains crisp on pure-white surfaces too.
ring_hi = Image.new("RGBA", (w * ss, h * ss), (0, 0, 0, 0))
rdraw = ImageDraw.Draw(ring_hi)
rdraw.ellipse(
    (cx - r + 2, cy - r + 2, cx + r - 2, cy + r - 2),
    outline=(2, 90, 187, 44),
    width=3 * ss,
)
ring = ring_hi.resize((w, h), Image.Resampling.LANCZOS)
ring.putalpha(ImageChops.multiply(ring.getchannel("A"), alpha))
master = Image.alpha_composite(master, ring)
master.save(master_out, format="PNG", optimize=True)

# Tight crop around the circular badge (with 2% padding) for crisp small icons (tray, 16px ICO, 28pt sidebar).
pad = 16
crop_box = (int(511.5 - 474 - pad), int(510.0 - 474 - pad), int(511.5 + 474 + pad), int(510.0 + 474 + pad))
tight = master.crop(crop_box)

ui_64 = tight.resize((64, 64), Image.Resampling.LANCZOS)
ui_64.save(ui_png_out, format="PNG", optimize=True)


def encode_dib_bgra(img: Image.Image) -> bytes:
    """Encode an RGBA image into a 32-bit bottom-up BGRA BITMAPINFOHEADER + XOR + AND mask for .ico."""
    iw, ih = img.size
    rgba = img.tobytes("raw", "RGBA")
    row_bytes = iw * 4
    xor_rows = []
    and_stride = ((iw + 31) // 32) * 4
    and_rows = []
    for y in range(ih - 1, -1, -1):
        off = y * row_bytes
        row = bytearray(row_bytes)
        and_row = bytearray(and_stride)
        for x in range(iw):
            r_c, g_c, b_c, a_c = rgba[off + x * 4 : off + x * 4 + 4]
            row[x * 4 : x * 4 + 4] = bytes((b_c, g_c, r_c, a_c))
            if a_c == 0:
                and_row[x >> 3] |= 0x80 >> (x & 7)
        xor_rows.append(bytes(row))
        and_rows.append(bytes(and_row))
    xor_data = b"".join(xor_rows)
    and_data = b"".join(and_rows)
    bih = struct.pack(
        "<IIIHHIIIIII",
        40,  # biSize
        iw,  # biWidth
        ih * 2,  # biHeight (XOR + AND)
        1,  # biPlanes
        32,  # biBitCount
        0,  # BI_RGB
        len(xor_data) + len(and_data),
        0,
        0,
        0,
        0,
    )
    return bih + xor_data + and_data


ico_sizes = [16, 20, 24, 32, 48, 64, 128, 256]
payloads = []
for sz in ico_sizes:
    frame = tight.resize((sz, sz), Image.Resampling.LANCZOS)
    if sz == 256:
        buf = io.BytesIO()
        frame.save(buf, format="PNG", optimize=True)
        payloads.append((sz, buf.getvalue()))
    else:
        payloads.append((sz, encode_dib_bgra(frame)))

header = struct.pack("<HHH", 0, 1, len(payloads))
offset = 6 + 16 * len(payloads)
entries = []
for sz, data in payloads:
    dim = 0 if sz >= 256 else sz
    entries.append(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
    offset += len(data)

with open(ico_out, "wb") as f:
    f.write(header)
    for e in entries:
        f.write(e)
    for _, data in payloads:
        f.write(data)
PY
cp "${OUT_ICO}" "${EMBED_ICO}"

if [[ "$(uname -s)" == "Darwin" ]] && command -v iconutil >/dev/null 2>&1; then
  ICONSET="${WORK_DIR}/AppIcon.iconset"
  mkdir -p "${ICONSET}"
  for spec in \
    "16:icon_16x16.png" \
    "32:icon_16x16@2x.png" \
    "32:icon_32x32.png" \
    "64:icon_32x32@2x.png" \
    "128:icon_128x128.png" \
    "256:icon_128x128@2x.png" \
    "256:icon_256x256.png" \
    "512:icon_256x256@2x.png" \
    "512:icon_512x512.png" \
    "1024:icon_512x512@2x.png"; do
    size="${spec%%:*}"
    file="${spec##*:}"
    sips -z "${size}" "${size}" "${MASTER_PNG}" --out "${ICONSET}/${file}" >/dev/null
  done
  iconutil -c icns "${ICONSET}" -o "${OUT_ICNS}"
  echo "ok: generated ${OUT_ICNS}"
fi

echo "ok: generated ${OUT_ICO}, ${EMBED_ICO} and ${OUT_UI_PNG} from ${SRC}"
