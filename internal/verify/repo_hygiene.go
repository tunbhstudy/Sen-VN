// Tệp repo_hygiene.go thực thi Cổng Vệ Sinh Kho Mã (CI-CLEAN-01): tự gia cố .gitignore, quét chặn rác Sen/AI/cache trước khi push và dọn sạch chỉ mục Git an toàn.
package verify

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// maxHygieneFileBytes đặt ngưỡng cảnh báo tệp nặng bất thường (5MB) nằm ngoài thư mục tài nguyên public/assets.
const maxHygieneFileBytes = 5 * 1024 * 1024

// HygieneFinding mô tả một tệp rác hoặc cảnh báo cấu trúc phát hiện được trong chỉ mục Git của dự án.
type HygieneFinding struct {
	Path     string `json:"path"`
	Category string `json:"category"` // SEN_INTERNAL | AI_HARNESS | BUILD_CACHE | LARGE_FILE | REDUNDANT_KEEP
	Reason   string `json:"reason"`
}

// HygieneReport tổng hợp danh sách tệp rác bị chặn cứng (Blocked) và cảnh báo nhẹ (Warnings) trước khi push.
type HygieneReport struct {
	Blocked  []HygieneFinding `json:"blocked,omitempty"`
	Warnings []HygieneFinding `json:"warnings,omitempty"`
}

// CleanResult ghi nhận kết quả dọn dẹp an toàn từ lệnh `sen status --clean-repo`.
type CleanResult struct {
	UntrackedFromIndex []string `json:"untracked_from_index,omitempty"`
	RemovedCacheDirs   []string `json:"removed_cache_dirs,omitempty"`
	AddedGitignore     []string `json:"added_gitignore,omitempty"`
}

// baseGitignoreHygieneRules liệt kê các mẫu bỏ qua chuẩn áp dụng cho mọi kho Git nhằm ngăn rò rỉ tệp nội bộ Sen/AI và cache biên dịch.
var baseGitignoreHygieneRules = []string{
	".sen/",
	".agents/",
	".claude/",
	".codex/",
	".cursor/",
	".windsurf/",
	"__pycache__/",
	"*.pyc",
	"*.pyo",
	".pytest_cache/",
	"*.tsbuildinfo",
	".DS_Store",
	"Thumbs.db",
	"*.tmp",
	"*.bak",
}

// fastModeGitignoreRules liệt kê các tệp điều phối AI/trạng thái cá nhân chỉ cần giữ cục bộ ở chế độ WF_FAST.
var fastModeGitignoreRules = []string{
	"PROJECT_STATUS.md",
	"ROADMAP.md",
	"TASKS.md",
	"AGENTS.md",
	"CLAUDE.md",
}

// IsHygieneBlockedPath kiểm tra một đường dẫn trong chỉ mục Git có thuộc nhóm rác bị cấm bởi CI-CLEAN-01 hay không.
func IsHygieneBlockedPath(rel, workflowTier string) (category, reason string, blocked bool) {
	norm := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rel)), "./"))
	base := filepath.Base(norm)
	// 1. Chặn tuyệt đối sổ cái nội bộ .sen/ để không bao giờ rò rỉ state.db, config.hmac hay log máy cá nhân lên Git.
	if norm == ".sen" || strings.HasPrefix(norm, ".sen/") {
		return "SEN_INTERNAL", "internal Sen-VN ledger/config must never be committed to Git", true
	}
	// 2. Chặn cấu hình AI harness cục bộ và (ở WF_FAST cá nhân) các tệp trạng thái điều phối nội bộ.
	for _, prefix := range []string{".agents/", ".claude/", ".codex/", ".cursor/", ".windsurf/"} {
		if strings.HasPrefix(norm, prefix) {
			return "AI_HARNESS", "local AI harness config/skill directory should not pollute project repository", true
		}
	}
	if norm == ".github/copilot-setup-steps.yml" || base == "claude.md" {
		return "AI_HARNESS", "AI assistant instruction/setup file should stay local", true
	}
	if strings.EqualFold(strings.TrimSpace(workflowTier), "WF_FAST") {
		switch norm {
		case "project_status.md", "roadmap.md", "tasks.md":
			return "AI_HARNESS", "Sen WF_FAST personal tracking doc should not be pushed to product repo", true
		}
	}
	// 3. Chặn rác cache biên dịch, thư mục dependency, bytecode và tệp tạm hệ điều hành.
	for _, dirPrefix := range []string{"__pycache__/", ".pytest_cache/", "node_modules/", ".next/", ".nuxt/", ".svelte-kit/", "dist/", "build/", "coverage/"} {
		if strings.HasPrefix(norm, dirPrefix) || strings.Contains(norm, "/"+dirPrefix) {
			return "BUILD_CACHE", "build/cache/dependency artifact must be gitignored", true
		}
	}
	for _, ext := range []string{".pyc", ".pyo", ".tsbuildinfo", ".log", ".tmp", ".bak", ".orig"} {
		if strings.HasSuffix(base, ext) {
			return "BUILD_CACHE", "compiled bytecode or temporary/log file must not be pushed", true
		}
	}
	if base == ".ds_store" || base == "thumbs.db" {
		return "BUILD_CACHE", "OS metadata junk file must not be pushed", true
	}
	return "", "", false
}

// EnsureGitignoreHygiene tự động bổ sung các mẫu bỏ qua còn thiếu vào .gitignore (chỉ chạy trên kho Git, bảo toàn 100% quy tắc sẵn có).
func EnsureGitignoreHygiene(root, workflowTier string) ([]string, error) {
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		return nil, nil
	}
	giPath := filepath.Join(root, ".gitignore")
	existingRaw := ""
	if b, err := os.ReadFile(giPath); err == nil {
		existingRaw = string(b)
	}
	// Lập chỉ mục các dòng quy tắc hiện có (không phân biệt hoa/thường và dấu gạch chéo cuối) để tránh chèn trùng.
	existingSet := make(map[string]bool)
	for _, line := range strings.Split(existingRaw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		existingSet[strings.ToLower(trimmed)] = true
		existingSet[strings.ToLower(strings.TrimSuffix(trimmed, "/"))] = true
	}

	rules := append([]string(nil), baseGitignoreHygieneRules...)
	if strings.EqualFold(strings.TrimSpace(workflowTier), "WF_FAST") {
		rules = append(rules, fastModeGitignoreRules...)
	}
	var added []string
	for _, r := range rules {
		low := strings.ToLower(strings.TrimSpace(r))
		if existingSet[low] || existingSet[strings.TrimSuffix(low, "/")] {
			continue
		}
		added = append(added, r)
		existingSet[low] = true
	}
	if len(added) == 0 {
		return nil, nil
	}

	// Nối khối Sen-VN Repo Hygiene vào cuối .gitignore mà không chạm vào bất kỳ dòng nào đã có sẵn.
	var sb strings.Builder
	sb.WriteString(existingRaw)
	if len(existingRaw) > 0 && !strings.HasSuffix(existingRaw, "\n") {
		sb.WriteString("\n")
	}
	if len(existingRaw) > 0 {
		sb.WriteString("\n")
	}
	sb.WriteString("# Sen-VN Repo Hygiene (CI-CLEAN-01)\n")
	for _, r := range added {
		sb.WriteString(r + "\n")
	}
	if err := os.WriteFile(giPath, []byte(sb.String()), 0o644); err != nil {
		return nil, err
	}
	return added, nil
}

// ScanRepoHygiene quét toàn bộ tệp đã stage và đang được Git theo dõi để chặn rác CI-CLEAN-01 trước khi commit/push.
func ScanRepoHygiene(ctx context.Context, root, workflowTier string) (*HygieneReport, error) {
	rep := &HygieneReport{}
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		return rep, nil
	}
	// Gom danh sách hợp nhất giữa tệp đã stage và tệp đang được Git theo dõi (git ls-files).
	pathSet := make(map[string]string)
	addLines := func(raw string) {
		for _, line := range strings.Split(raw, "\n") {
			p := filepath.ToSlash(strings.TrimSpace(line))
			if p == "" {
				continue
			}
			key := strings.ToLower(p)
			if _, ok := pathSet[key]; !ok {
				pathSet[key] = p
			}
		}
	}
	if staged, err := runDirectGit(ctx, root, 15*time.Second, "diff", "--cached", "--name-only"); err == nil {
		addLines(staged)
	}
	if tracked, err := runDirectGit(ctx, root, 15*time.Second, "ls-files"); err == nil {
		addLines(tracked)
	}

	paths := make([]string, 0, len(pathSet))
	for _, p := range pathSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	// Đánh giá từng tệp theo quy tắc chặn cứng CI-CLEAN-01 và cảnh báo tệp nặng/placeholder thừa.
	dirCounts := make(map[string]int)
	for _, p := range paths {
		dirCounts[filepath.ToSlash(filepath.Dir(p))]++
	}
	for _, p := range paths {
		if cat, reason, blocked := IsHygieneBlockedPath(p, workflowTier); blocked {
			rep.Blocked = append(rep.Blocked, HygieneFinding{Path: p, Category: cat, Reason: reason})
			continue
		}
		lower := strings.ToLower(p)
		if filepath.Base(lower) == ".gitkeep" && dirCounts[filepath.ToSlash(filepath.Dir(p))] > 1 {
			rep.Warnings = append(rep.Warnings, HygieneFinding{
				Path: p, Category: "REDUNDANT_KEEP", Reason: "redundant .gitkeep in non-empty directory",
			})
		}
		if !strings.HasPrefix(lower, "public/") && !strings.HasPrefix(lower, "assets/") {
			if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err == nil && !info.IsDir() && info.Size() > maxHygieneFileBytes {
				rep.Warnings = append(rep.Warnings, HygieneFinding{
					Path: p, Category: "LARGE_FILE", Reason: fmt.Sprintf("tracked file exceeds 5MB (%d bytes) outside public/assets", info.Size()),
				})
			}
		}
	}
	return rep, nil
}

// CleanRepoHygiene gỡ tệp rác CI-CLEAN-01 khỏi chỉ mục Git (không xóa mã nguồn), dọn thư mục cache thuần túy và cập nhật .gitignore.
func CleanRepoHygiene(ctx context.Context, root, workflowTier string) (*CleanResult, error) {
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		return nil, fmt.Errorf("cannot --clean-repo: %q is not a git repository", root)
	}
	rep, err := ScanRepoHygiene(ctx, root, workflowTier)
	if err != nil {
		return nil, err
	}
	res := &CleanResult{}

	// 1. Gỡ các tệp rác đang bị theo dõi khỏi chỉ mục Git qua `git rm --cached` (giữ nguyên dữ liệu cục bộ nếu cần).
	if len(rep.Blocked) > 0 {
		rmPaths := make([]string, 0, len(rep.Blocked))
		for _, f := range rep.Blocked {
			rmPaths = append(rmPaths, f.Path)
		}
		args := append([]string{"rm", "--cached", "-f", "--ignore-unmatch", "--"}, rmPaths...)
		if _, rmErr := runDirectGit(ctx, root, 30*time.Second, args...); rmErr != nil {
			return nil, rmErr
		}
		res.UntrackedFromIndex = rmPaths
	}

	// 2. Xóa các thư mục cache thuần túy trên đĩa (.pytest_cache, __pycache__) mà không đụng tới thư mục nguồn hay .sen/.
	var cacheDirs []string
	_ = filepath.WalkDir(root, func(full string, d fs.DirEntry, wErr error) error {
		if wErr != nil || !d.IsDir() {
			return nil
		}
		name := strings.ToLower(d.Name())
		switch name {
		case ".git", ".sen", "node_modules", ".next", "vendor":
			return filepath.SkipDir
		case ".pytest_cache", "__pycache__":
			if rel, rErr := filepath.Rel(root, full); rErr == nil {
				cacheDirs = append(cacheDirs, filepath.ToSlash(rel))
			}
			return filepath.SkipDir
		}
		return nil
	})
	for _, rel := range cacheDirs {
		if os.RemoveAll(filepath.Join(root, filepath.FromSlash(rel))) == nil {
			res.RemovedCacheDirs = append(res.RemovedCacheDirs, rel)
		}
	}

	// 3. Tự động bổ sung các mẫu bỏ qua vào .gitignore để rác không tái xuất hiện ở lần push sau.
	added, giErr := EnsureGitignoreHygiene(root, workflowTier)
	if giErr != nil {
		return res, giErr
	}
	res.AddedGitignore = added
	return res, nil
}

// formatHygieneBlockError định dạng thông báo lỗi CI-CLEAN-01 súc tích kèm hướng dẫn chạy `sen status --clean-repo`.
func formatHygieneBlockError(rep *HygieneReport) error {
	if rep == nil || len(rep.Blocked) == 0 {
		return nil
	}
	var items []string
	limit := len(rep.Blocked)
	if limit > 12 {
		limit = 12
	}
	for i := 0; i < limit; i++ {
		f := rep.Blocked[i]
		items = append(items, fmt.Sprintf("%s [%s]", f.Path, f.Category))
	}
	extra := ""
	if len(rep.Blocked) > limit {
		extra = fmt.Sprintf(" (+%d more)", len(rep.Blocked)-limit)
	}
	return fmt.Errorf(
		"SEN-STD-CI-001 CI-CLEAN-01 repo hygiene violation (%d junk file(s) tracked/staged): %s%s — run `sen status --clean-repo` to untrack junk and update .gitignore before pushing",
		len(rep.Blocked), strings.Join(items, ", "), extra,
	)
}
