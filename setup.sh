#!/usr/bin/env sh
# Cài sen từ chính bản clone này: truyền --from-clone <thư mục chứa setup.sh> để build từ mã nguồn và liên kết plugin.
# Nếu người dùng chọn nguồn khác (--update, --source, --repo, --from-clone) thì chuyển nguyên tham số cho trình cài đặt.
set -eu
SCRIPT_DIR="$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P)"
for arg in "$@"; do
    case "$arg" in
        --update|--source|--repo|--from-clone)
            exec sh "$SCRIPT_DIR/scripts/install-sen.sh" "$@"
            ;;
    esac
done
exec sh "$SCRIPT_DIR/scripts/install-sen.sh" --from-clone "$SCRIPT_DIR" "$@"
