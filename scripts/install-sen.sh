#!/usr/bin/env sh
# Trình cài đặt và cập nhật CLI `sen` cho macOS và Linux kèm xác thực SHA-256 qua HTTPS (UTF-8 không BOM, chuẩn LF).
# Mặc định tải từ GitLab Releases (kho chính) kèm kiểm SHA-256. Dùng --from-clone <thư mục clone> (setup.sh tự truyền) để
# biên dịch từ mã nguồn vào <clone>/.cache/bin bằng Go và liên kết plugin Antigravity từ chính bản clone đó.
set -eu

REPO="developer.fs.0110/Sen-VN"
REPO_SET="0"
SOURCE=""
FROM_CLONE=""
EXPECTED_SHA256=""
INSTALL_DIR="${HOME}/.local/bin"
WORKSPACE=""
PACKS=""
SKIP_COMPANIONS="0"
UPDATE_MODE="0"
CONFIGURE_HOOKS="1"
HOOKS_CONFIG="${HOME}/.gemini/config/hooks.json"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --repo)            REPO="$2"; REPO_SET="1"; shift 2 ;;
        --source)          SOURCE="$2"; shift 2 ;;
        --from-clone)      FROM_CLONE="$2"; shift 2 ;;
        --sha256)          EXPECTED_SHA256="$2"; shift 2 ;;
        --install-dir)     INSTALL_DIR="$2"; shift 2 ;;
        --workspace)       WORKSPACE="$2"; shift 2 ;;
        --packs)           PACKS="$2"; shift 2 ;;
        --skip-companions) SKIP_COMPANIONS="1"; shift 1 ;;
        --update)          UPDATE_MODE="1"; shift 1 ;;
        --no-hooks)        CONFIGURE_HOOKS="0"; shift 1 ;;
        --hooks-config)    HOOKS_CONFIG="$2"; shift 2 ;;
        *) echo "Unknown flag: $1" >&2; exit 1 ;;
    esac
done

# Từ chối URL HTTP không mã hóa và bắt buộc truyền --sha256 nếu tải từ URL HTTPS tùy chỉnh.
case "$SOURCE" in
    http://*)
        echo "Insecure HTTP URL is forbidden ($SOURCE); use https:// with --sha256." >&2
        exit 1
        ;;
    https://*)
        if [ -z "$EXPECTED_SHA256" ]; then
            echo "--sha256 is required when downloading from a direct HTTPS URL ($SOURCE)." >&2
            exit 1
        fi
        ;;
esac

mkdir -p "$INSTALL_DIR"
TMP_SUM="$(mktemp)"
TMP_BIN="$(mktemp)"
cleanup() { rm -f "$TMP_SUM" "$TMP_BIN"; }
trap cleanup EXIT

# Tính mã băm SHA-256 tương thích cả Linux (sha256sum) và macOS (shasum -a 256).
compute_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{ print tolower($1) }'
    else
        shasum -a 256 "$1" | awk '{ print tolower($1) }'
    fi
}

# Hợp nhất khóa "sen-vn" vào ~/.gemini/config/hooks.json mà không xóa các khóa hook sẵn có khác.
merge_antigravity_hooks() {
    cfg_path="$1"
    sen_exe="$2"
    mkdir -p "$(dirname "$cfg_path")"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$cfg_path" "$sen_exe" <<'PY'
import json, os, sys
cfg_path, sen_exe = sys.argv[1], sys.argv[2]
data = {}
if os.path.isfile(cfg_path):
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
            if raw:
                data = json.loads(raw)
    except Exception:
        data = {}
q = f'"{sen_exe}"' if " " in sen_exe else sen_exe
data.pop("sen-mvp", None)
data["sen-vn"] = {
    "SessionStart": [{"type": "command", "command": f"{q} brief --hook SessionStart"}],
    "PreInvocation": [{"type": "command", "command": f"{q} brief --hook PreInvocation"}],
    "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": f"{q} brief --hook PreToolUse"}]}],
    "Stop": [{"type": "command", "command": f"{q} brief --hook Stop"}],
}
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
    elif command -v jq >/dev/null 2>&1 && [ -f "$cfg_path" ]; then
        tmp_json="$(mktemp)"
        case "$sen_exe" in
            *" "*) bin_cmd="\"$sen_exe\"" ;;
            *)     bin_cmd="$sen_exe" ;;
        esac
        jq --arg bin "$bin_cmd" 'del(.["sen-mvp"]) | .["sen-vn"] = {
          "SessionStart": [{"type":"command","command":($bin + " brief --hook SessionStart")}],
          "PreInvocation": [{"type":"command","command":($bin + " brief --hook PreInvocation")}],
          "PreToolUse": [{"matcher":"*","hooks":[{"type":"command","command":($bin + " brief --hook PreToolUse")}]}],
          "Stop": [{"type":"command","command":($bin + " brief --hook Stop")}]
        }' "$cfg_path" > "$tmp_json" && mv "$tmp_json" "$cfg_path"
    elif [ ! -f "$cfg_path" ]; then
        case "$sen_exe" in
            *" "*) bin_cmd="\"$sen_exe\"" ;;
            *)     bin_cmd="$sen_exe" ;;
        esac
        cat > "$cfg_path" <<EOF
{
  "sen-vn": {
    "SessionStart": [{"type": "command", "command": "$bin_cmd brief --hook SessionStart"}],
    "PreInvocation": [{"type": "command", "command": "$bin_cmd brief --hook PreInvocation"}],
    "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "$bin_cmd brief --hook PreToolUse"}]}],
    "Stop": [{"type": "command", "command": "$bin_cmd brief --hook Stop"}]
  }
}
EOF
    else
        echo "WARNING: Could not merge 'sen-vn' into existing $cfg_path (neither python3 nor jq is installed); existing file left untouched." >&2
        return 0
    fi
    echo "Registered Antigravity lifecycle hooks ('sen-vn') in: $cfg_path"
}

# Từ chối đường dẫn trong bản clone nếu nó là liên kết tượng trưng, không thuộc người dùng hiện tại, hoặc ai cũng ghi được.
refuse_untrusted_path() {
    if [ -L "$1" ]; then
        echo "--from-clone: $1 is a symbolic link; refusing to build or link it." >&2
        exit 1
    fi
    if [ ! -O "$1" ]; then
        echo "--from-clone: $1 is not owned by the current user; refusing to build or link it." >&2
        exit 1
    fi
    if [ -n "$(find "$1" -maxdepth 0 -perm -0002 2>/dev/null)" ]; then
        echo "--from-clone: $1 is writable by every user; refusing to build or link it." >&2
        exit 1
    fi
}

# Chỉ build từ mã nguồn và liên kết plugin khi người dùng tự chỉ ra bản clone bằng --from-clone <thư mục>.
# Script không bao giờ tự đoán bản clone từ $0 hay thư mục hiện tại: mọi cách đoán đều bị đánh lừa được
# (curl | sh, script lưu ở thư mục dùng chung, symlink tên scripts/). Không có cờ thì luôn tải bản phát hành kèm kiểm SHA-256.
# Không bao giờ dùng tệp sen ở gốc repo, và không tái dùng tệp .cache/bin/sen có sẵn vì nó chưa được kiểm mã băm.
VERIFIED_CLONE_ROOT=""
if [ -n "$FROM_CLONE" ]; then
    # Bước 1: không cho trộn với các nguồn khác để tránh mơ hồ về bản nào được cài.
    if [ -n "$SOURCE" ] || [ "$UPDATE_MODE" = "1" ] || [ "$REPO_SET" = "1" ]; then
        echo "--from-clone cannot be combined with --source, --update or --repo." >&2
        exit 1
    fi
    # Bước 2: phân giải đường dẫn thật (bỏ qua symlink) rồi kiểm module, chủ sở hữu và quyền ghi.
    if ! CLONE_ROOT="$(CDPATH= cd -P -- "$FROM_CLONE" 2>/dev/null && pwd -P)"; then
        echo "--from-clone: folder not found: $FROM_CLONE" >&2
        exit 1
    fi
    if [ ! -f "$CLONE_ROOT/go.mod" ] || [ ! -d "$CLONE_ROOT/cmd/sen" ] \
        || ! grep -Eq '^module[[:space:]]+github\.com/developerfs0110/Sen-VN[[:space:]]*$' "$CLONE_ROOT/go.mod"; then
        echo "--from-clone: $CLONE_ROOT is not a Sen-VN clone (go.mod must declare the Sen-VN Go module and cmd/sen must exist)." >&2
        exit 1
    fi
    for trusted in "$CLONE_ROOT" "$CLONE_ROOT/go.mod" "$CLONE_ROOT/cmd" "$CLONE_ROOT/cmd/sen" "$CLONE_ROOT/plugin.json" "$CLONE_ROOT/hooks.json"; do
        if [ -e "$trusted" ] || [ -L "$trusted" ]; then
            refuse_untrusted_path "$trusted"
        fi
    done
    # Bước 3: tìm Go theo đường dẫn tuyệt đối trước khi cd, để tệp ./go trong bản clone không bao giờ được chạy.
    GO_BIN="$(command -v go 2>/dev/null || true)"
    case "$GO_BIN" in
        /*) ;;
        *)
            echo "--from-clone needs Go on PATH (as an absolute path) to build sen from source." >&2
            exit 1
            ;;
    esac
    # Bước 4: build vào .cache/bin; GOWORK=off và -mod=readonly để go.work hay GOFLAGS bên ngoài không thay mã phụ thuộc.
    CACHED_BIN="$CLONE_ROOT/.cache/bin/sen"
    echo "Building sen from source into $CACHED_BIN ..."
    mkdir -p "$CLONE_ROOT/.cache/bin"
    if (cd "$CLONE_ROOT" && CGO_ENABLED=0 GOWORK=off GOFLAGS=-mod=readonly "$GO_BIN" build -trimpath -ldflags="-s -w" -o "$CACHED_BIN" ./cmd/sen); then
        SOURCE="$CACHED_BIN"
        VERIFIED_CLONE_ROOT="$CLONE_ROOT"
    else
        echo "go build failed; not installing a stale binary." >&2
        exit 1
    fi
fi

if [ -z "$SOURCE" ]; then
    # Tự động nhận diện hệ điều hành và kiến trúc CPU để tải đúng tệp thực thi từ bản phát hành mới nhất trên GitLab.
    UNAME_S="$(uname -s | tr '[:upper:]' '[:lower:]')"
    case "$UNAME_S" in
        darwin*) OS="darwin" ;;
        linux*)  OS="linux" ;;
        *) echo "Unsupported OS: $UNAME_S" >&2; exit 1 ;;
    esac
    UNAME_M="$(uname -m)"
    case "$UNAME_M" in
        x86_64|amd64)  ARCH="amd64" ;;
        arm64|aarch64) ARCH="arm64" ;;
        *) echo "Unsupported arch: $UNAME_M" >&2; exit 1 ;;
    esac
    ASSET="sen-${OS}-${ARCH}"
    BASE_URL="https://gitlab.com/${REPO}/-/releases/permalink/latest/downloads"
    curl -fsSL "$BASE_URL/checksums.txt" -o "$TMP_SUM"
    curl -fsSL "$BASE_URL/$ASSET" -o "$TMP_BIN"
    EXPECTED_SHA256="$(awk -v a="$ASSET" '$2 == a || $2 == "*"a { print tolower($1); exit }' "$TMP_SUM")"
    if [ -z "$EXPECTED_SHA256" ]; then
        echo "Missing SHA-256 entry for $ASSET in checksums.txt" >&2
        exit 1
    fi
    SRC_FILE="$TMP_BIN"
elif printf '%s' "$SOURCE" | grep -q '^https://'; then
    curl -fsSL "$SOURCE" -o "$TMP_BIN"
    SRC_FILE="$TMP_BIN"
else
    SRC_FILE="$SOURCE"
fi

# Đối chiếu mã băm SHA-256 trước khi cấp quyền thực thi tại thư mục đích.
ACTUAL_SHA256="$(compute_sha256 "$SRC_FILE")"
if [ -n "$EXPECTED_SHA256" ]; then
    WANT_LOWER="$(printf '%s' "$EXPECTED_SHA256" | tr '[:upper:]' '[:lower:]')"
    if [ "$ACTUAL_SHA256" != "$WANT_LOWER" ]; then
        echo "SHA-256 verification FAILED! Expected $WANT_LOWER, got $ACTUAL_SHA256" >&2
        exit 1
    fi
    echo "SHA-256 verified: $ACTUAL_SHA256"
fi

cp "$SRC_FILE" "$INSTALL_DIR/sen"
chmod +x "$INSTALL_DIR/sen"
echo "Installed sen successfully at: $INSTALL_DIR/sen"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo "NOTE: $INSTALL_DIR is not in your PATH. Add the following line to ~/.zshrc or ~/.bashrc:"
        echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
        ;;
esac

if [ "$CONFIGURE_HOOKS" = "1" ] && [ -n "$HOOKS_CONFIG" ]; then
    merge_antigravity_hooks "$HOOKS_CONFIG" "$INSTALL_DIR/sen"
fi

# Liên kết plugin Sen-VN toàn cục vào Antigravity (~/.gemini/config/plugins/sen-vn) chỉ khi đã build từ --from-clone.
# Liên kết cũ trỏ sang thư mục khác (ví dụ do bản cài đặt cũ tạo) bị thay; một thư mục thật ở đó thì giữ nguyên và cảnh báo.
if [ -n "$VERIFIED_CLONE_ROOT" ] && [ -f "$VERIFIED_CLONE_ROOT/plugin.json" ]; then
    GLOBAL_PLUGIN_DIR="${HOME}/.gemini/config/plugins/sen-vn"
    mkdir -p "$(dirname "$GLOBAL_PLUGIN_DIR")"
    if [ -L "$GLOBAL_PLUGIN_DIR" ]; then
        CURRENT_TARGET="$(readlink "$GLOBAL_PLUGIN_DIR" 2>/dev/null || true)"
        if [ "$CURRENT_TARGET" != "$VERIFIED_CLONE_ROOT" ]; then
            echo "WARNING: $GLOBAL_PLUGIN_DIR pointed to '$CURRENT_TARGET'; relinking it to $VERIFIED_CLONE_ROOT." >&2
            rm -f "$GLOBAL_PLUGIN_DIR"
        fi
    elif [ -e "$GLOBAL_PLUGIN_DIR" ]; then
        echo "WARNING: $GLOBAL_PLUGIN_DIR exists and is not a link; left untouched. Check what it contains." >&2
    fi
    if [ ! -e "$GLOBAL_PLUGIN_DIR" ] && [ ! -L "$GLOBAL_PLUGIN_DIR" ]; then
        if ln -s "$VERIFIED_CLONE_ROOT" "$GLOBAL_PLUGIN_DIR" 2>/dev/null; then
            echo "Linked Sen-VN plugin into Antigravity global plugins: $GLOBAL_PLUGIN_DIR"
        else
            echo "WARNING: could not link the Sen-VN plugin into $GLOBAL_PLUGIN_DIR." >&2
        fi
    fi
fi

# Khởi tạo hoặc đồng bộ ngay không gian làm việc cùng các gói kỹ năng nếu người dùng chỉ định --workspace.
if [ -n "$WORKSPACE" ]; then
    mkdir -p "$WORKSPACE"
    if [ "$UPDATE_MODE" = "1" ] && [ -f "$WORKSPACE/.sen/state.db" ] && [ -z "$PACKS" ]; then
        (cd "$WORKSPACE" && "$INSTALL_DIR/sen" init --update)
    else
        set -- init
        if [ "$SKIP_COMPANIONS" = "0" ]; then
            set -- "$@" --install-companions
        fi
        if [ -n "$PACKS" ]; then
            set -- "$@" --packs "$PACKS"
        fi
        if [ "$UPDATE_MODE" = "1" ]; then
            set -- "$@" --update
        fi
        (cd "$WORKSPACE" && "$INSTALL_DIR/sen" "$@")
    fi
fi
