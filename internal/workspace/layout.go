// Tệp layout.go khởi tạo cấu trúc thư mục chuẩn 5 phân khu cho Workspace đa dự án (`sen init --workspace-layout`) một cách an toàn.
package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// StandardUmbrellaDirs liệt kê các thư mục phân khu chuẩn của một không gian làm việc đa dự án Sen-VN.
var StandardUmbrellaDirs = []string{
	".agents/plugins",
	".agents/skills",
	"Platform",
	"Projects",
	"References/Companions",
	"References/Upstream",
	"Scratch",
}

// WorkspaceLayoutManifest mô tả siêu dữ liệu đánh dấu thư mục mẹ đa dự án tại tệp .sen-workspace.json.
type WorkspaceLayoutManifest struct {
	Schema  string   `json:"schema"`
	Version string   `json:"version"`
	Zones   []string `json:"zones"`
}

// ScaffoldWorkspaceLayout dựng khung thư mục chuẩn cho Workspace đa dự án và chặn chạy nhầm bên trong kho mã dự án đơn lẻ.
func ScaffoldWorkspaceLayout(root string) ([]string, error) {
	// Bước 1: Chuẩn hóa đường dẫn gốc và chặn tuyệt đối việc tạo phân khu đa dự án ngay trong lòng một kho Git/Sen đơn lẻ.
	trimmed := strings.TrimSpace(root)
	if trimmed == "" {
		return nil, errors.New("workspace root path cannot be empty")
	}
	absRoot, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, err
	}
	markerPath := filepath.Join(absRoot, UmbrellaMarkerFile)
	if pathExists(filepath.Join(absRoot, ".sen", "state.db")) {
		return nil, fmt.Errorf("cannot --workspace-layout inside initialized single-project directory %q (.sen/state.db exists)", absRoot)
	}
	if (pathExists(filepath.Join(absRoot, ".git")) || hasStandaloneManifest(absRoot)) && !pathExists(markerPath) {
		return nil, fmt.Errorf("cannot --workspace-layout inside single-project repository %q (.git or project manifest exists); run on parent Workspace root", absRoot)
	}

	// Bước 2: Tạo đầy đủ các thư mục phân khu còn thiếu (bảo toàn nguyên vẹn 100% dữ liệu sẵn có) và ghi tệp .sen-workspace.json.
	var created []string
	for _, rel := range StandardUmbrellaDirs {
		full := filepath.Join(absRoot, filepath.FromSlash(rel))
		if !pathExists(full) {
			if mErr := os.MkdirAll(full, 0o755); mErr != nil {
				return created, fmt.Errorf("create workspace zone %s: %w", rel, mErr)
			}
			created = append(created, rel)
		}
	}
	if !pathExists(markerPath) {
		manifest := WorkspaceLayoutManifest{
			Schema:  "sen-workspace/v1",
			Version: CurrentVersion,
			Zones:   []string{"Platform", "Projects", "References/Companions", "References/Upstream", "Scratch"},
		}
		raw, jErr := json.MarshalIndent(manifest, "", "  ")
		if jErr != nil {
			return created, jErr
		}
		if wErr := os.WriteFile(markerPath, append(raw, '\n'), 0o644); wErr != nil {
			return created, wErr
		}
		created = append(created, UmbrellaMarkerFile)
	}
	return created, nil
}
