#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
WORKFLOW_DIR="${WORKFLOW_DIR:-$DEFAULT_REPO/build/lpm-workflow}"
REPO="${REPO:-$DEFAULT_REPO}"
HOST="${WEBDAV_HOST:-}"
IDENTITY="${CODESIGN_IDENTITY:-}"
UDID="${DEVICE_UDID:-}"
PROFILE="${PROVISIONING_PROFILE:-$WORKFLOW_DIR/profiles/cyanide.mobileprovision}"
SKIP_BUILD=0

while [ $# -gt 0 ]; do
    case "$1" in
        --skip-build) SKIP_BUILD=1; shift ;;
        --host) HOST="$2"; shift 2 ;;
        --udid) UDID="$2"; shift 2 ;;
        --identity) IDENTITY="$2"; shift 2 ;;
        --profile) PROFILE="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 [--skip-build] [--host HOST:PORT] [--udid UDID] [--identity SHA1] [--profile PATH]"
            echo "Env overrides: WORKFLOW_DIR, REPO, WEBDAV_HOST, CODESIGN_IDENTITY, DEVICE_UDID, PROVISIONING_PROFILE"
            exit 0
            ;;
        *) echo "Unknown arg: $1" >&2; exit 1 ;;
    esac
done

if [ -z "$UDID" ] && command -v idevice_id >/dev/null 2>&1; then
    UDID="$(idevice_id -l 2>/dev/null | head -n 1 || true)"
fi

mkdir -p "$WORKFLOW_DIR/profiles" "$WORKFLOW_DIR/artifacts"

if [ ! -f "$PROFILE" ]; then
    if [ -z "$HOST" ]; then
        echo "ERROR: Provisioning profile not found at $PROFILE and no --host / WEBDAV_HOST set." >&2
        exit 1
    fi
    echo "==> Fetching embedded.mobileprovision from device via WebDAV ($HOST)..."
    python3 - "$HOST" "$PROFILE" << 'PY'
import sys, urllib.request, xml.etree.ElementTree as ET

base = f"http://{sys.argv[1]}"
out_path = sys.argv[2]
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))

def listdir(p):
    req = urllib.request.Request(base + p, method="PROPFIND")
    req.add_header("Depth", "1")
    with urllib.request.urlopen(req, timeout=10) as r:
        root = ET.fromstring(r.read())
    ns = {"D": "DAV:"}
    return [resp.find("D:href", ns).text for resp in root.findall("D:response", ns) if resp.find("D:href", ns).text.rstrip("/") != p.rstrip("/")]

for b in listdir("/var/containers/Bundle/Application/"):
    if not b.endswith("/"):
        continue
    items = listdir(b)
    if any(x.rstrip("/").endswith("Cyanide.app") for x in items):
        mp_url = base + b + "Cyanide.app/embedded.mobileprovision"
        data = urllib.request.urlopen(mp_url, timeout=10).read()
        with open(out_path, "wb") as f:
            f.write(data)
        print("Saved provisioning profile:", out_path)
        sys.exit(0)
raise SystemExit("Could not locate Cyanide.app/embedded.mobileprovision on device")
PY
fi

if [ "$SKIP_BUILD" -eq 0 ]; then
    echo "==> Building Cyanide in $REPO..."
    (cd "$REPO" && ./build.sh)
fi

UNSIGNED_IPA="$REPO/build/Cyanide-2.0.9.ipa"
BUILT_APP="$REPO/build/DerivedData/Build/Products/Release-iphoneos/Cyanide.app"
if [ ! -f "$UNSIGNED_IPA" ] || [ ! -d "$BUILT_APP" ]; then
    echo "ERROR: Built artifacts missing in $REPO/build" >&2
    exit 1
fi

cp -f "$UNSIGNED_IPA" "$WORKFLOW_DIR/artifacts/Cyanide-2.0.9-LPM-unsigned.ipa"

if [ -z "$IDENTITY" ]; then
    echo "==> Unsigned IPA saved to $WORKFLOW_DIR/artifacts/Cyanide-2.0.9-LPM-unsigned.ipa"
    echo "WARN: No --identity / CODESIGN_IDENTITY set; skipping signing and install."
    exit 0
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT
mkdir -p "$STAGE_DIR/Payload"
STAGED_APP="$STAGE_DIR/Payload/Cyanide.app"
cp -R "$BUILT_APP" "$STAGED_APP"
rm -rf "$STAGED_APP/PlugIns"
cp -f "$PROFILE" "$STAGED_APP/embedded.mobileprovision"

ENT_PLIST="$STAGE_DIR/entitlements.plist"
python3 - "$PROFILE" "$STAGED_APP/Info.plist" "$ENT_PLIST" << 'PY'
import plistlib, sys

with open(sys.argv[1], "rb") as f:
    raw = f.read()
s = raw.find(b"<?xml")
e = raw.find(b"</plist>") + len(b"</plist>")
pl = plistlib.loads(raw[s:e])
ent = pl["Entitlements"]
with open(sys.argv[3], "wb") as f:
    plistlib.dump(ent, f)

app_id = ent.get("application-identifier", "")
bundle_id = app_id.split(".", 1)[1] if "." in app_id else app_id
with open(sys.argv[2], "rb") as f:
    info = plistlib.load(f)
info["CFBundleIdentifier"] = bundle_id
with open(sys.argv[2], "wb") as f:
    plistlib.dump(info, f)
print("Matched CFBundleIdentifier:", bundle_id)
PY

echo "==> Signing staged Cyanide.app..."
find "$STAGED_APP" -type f -name "*.dylib" -exec codesign -f -s "$IDENTITY" {} \;
find "$STAGED_APP" -type d -name "*.framework" -exec codesign -f -s "$IDENTITY" {} \;
codesign -f -s "$IDENTITY" --entitlements "$ENT_PLIST" "$STAGED_APP"
codesign --verify --deep --strict "$STAGED_APP"

SIGNED_IPA="$WORKFLOW_DIR/artifacts/Cyanide-2.0.9-LPM-signed.ipa"
rm -f "$SIGNED_IPA"
(cd "$STAGE_DIR" && zip -qry "$SIGNED_IPA" Payload)
echo "==> Wrote $SIGNED_IPA ($(du -h "$SIGNED_IPA" | awk '{print $1}'))"

if [ -n "$UDID" ]; then
    echo "==> Installing signed Cyanide.app onto device $UDID..."
    xcrun devicectl device install app --device "$UDID" "$STAGED_APP"
else
    echo "WARN: No USB device detected; skipped devicectl install."
fi

if [ -n "$HOST" ]; then
    echo "==> Uploading unsigned IPA to http://$HOST/var/mobile/Downloads/Cyanide-2.0.9-LPM.ipa..."
    if curl --noproxy '*' -sS -f --max-time 15 -T "$WORKFLOW_DIR/artifacts/Cyanide-2.0.9-LPM-unsigned.ipa" \
        "http://$HOST/var/mobile/Downloads/Cyanide-2.0.9-LPM.ipa" -w "WebDAV upload HTTP %{http_code}\n"; then
        :
    else
        echo "WARN: WebDAV upload skipped/failed (is Filza WebDAV active at $HOST?)."
    fi
fi

echo "==> Done."
