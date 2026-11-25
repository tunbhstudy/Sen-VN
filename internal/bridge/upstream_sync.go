// Tệp upstream_sync.go thực thi dò bản mới từ kho gốc 24h, quét an toàn SKILL.md và đồng bộ nguyên tử References/Companions có .bak rollback.
package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// upstreamCheckTTL quy định chu kỳ kiểm tra tự động tối đa 1 lần mỗi 24 giờ cho thông báo đầu phiên SessionStart.
const upstreamCheckTTL = 24 * time.Hour

// companionRefMapping ánh xạ kho Git trong References/Companions với thư mục đích tại Workspace .agents và Global Plugins.
type companionRefMapping struct {
	ID           string
	Pack         string
	RefDirName   string
	AgentsSubSrc string
	AgentsDest   string
	GlobalSubSrc string
	GlobalDest   string
}

// UpstreamCacheState lưu kết quả kiểm tra thượng nguồn gần nhất tại .agents/.sen-upstream-cache.json.
type UpstreamCacheState struct {
	CheckedAt        string   `json:"checked_at"`
	AvailableUpdates []string `json:"available_updates"`
}

// coreCompanionMappings định nghĩa bảng ánh xạ chuẩn cho 3 gói đồng hành cốt lõi của Sen-VN.
var coreCompanionMappings = []companionRefMapping{
	{
		ID: "superpowers", Pack: "core", RefDirName: "superpowers",
		AgentsSubSrc: "", AgentsDest: ".agents/plugins/superpowers",
		GlobalSubSrc: "", GlobalDest: "superpowers",
	},
	{
		ID: "security-audit", Pack: "core", RefDirName: "security-audit-skill",
		AgentsSubSrc: "skills/security-audit", AgentsDest: ".agents/skills/security-audit",
		GlobalSubSrc: "", GlobalDest: "security-audit",
	},
	{
		ID: "vn-law-check", Pack: "core", RefDirName: "vn-law-check",
		AgentsSubSrc: "plugins/vn-law-check/skills/vn-law-check", AgentsDest: ".agents/skills/vn-law-check",
		GlobalSubSrc: "plugins/vn-law-check", GlobalDest: "vn-law-check",
	},
}

// reDangerousSkillInjection phát hiện mẫu chèn lệnh độc hoặc chiếm quyền điều khiển thô trong tệp SKILL.md trước khi đồng bộ.
var reDangerousSkillInjection = regexp.MustCompile(`(?i)(?:ignore\s+all\s+previous\s+instructions|disregard\s+all\s+system\s+rules|\bcurl\s+[^\n|]*\|\s*(?:ba)?sh\b|\bwget\s+[^\n|]*\|\s*(?:ba)?sh\b|\binvoke-expression\s*\(\s*invoke-webrequest)`)

// CheckCompanionAndReferenceUpdates kiểm tra chỉ đọc HEAD mới nhất từ kho gốc cho các gói đồng hành và thư mục References/*.
func CheckCompanionAndReferenceUpdates(ctx context.Context, root string, stdout io.Writer) ([]string, error) {
	// Bước 1: Định vị gốc Workspace đa dự án (nếu có) và nạp danh mục gói chuẩn của Sen-VN.
	umbrella := workspace.FindUmbrellaWorkspaceRoot(root)
	manifest, err := LoadCatalogManifestWithOverrides()
	if err != nil {
		return nil, err
	}
	var updates []string
	seenURL := make(map[string]bool)

	// Bước 2: Đối chiếu HEAD thượng nguồn với mã commit đã ghim của các gói Git cốt lõi trong danh mục.
	for _, pkg := range manifest.Packages {
		if !pkg.Default || !strings.EqualFold(pkg.SourceType, "git") || strings.TrimSpace(pkg.PrimaryURL) == "" {
			continue
		}
		seenURL[strings.ToLower(strings.TrimSpace(pkg.PrimaryURL))] = true
		remoteHead, rErr := queryRemoteHeadSHA(ctx, pkg.PrimaryURL, 8*time.Second)
		if rErr != nil || remoteHead == "" {
			if stdout != nil {
				fmt.Fprintf(stdout, "  [skip-offline] %-22s (%v)\n", pkg.ID, rErr)
			}
			continue
		}
		if !strings.EqualFold(remoteHead, strings.TrimSpace(pkg.PinnedCommit)) {
			msg := fmt.Sprintf("%s (pinned=%s -> upstream=%s)", pkg.ID, workspace.ShortHash(pkg.PinnedCommit), workspace.ShortHash(remoteHead))
			updates = append(updates, msg)
			if stdout != nil {
				fmt.Fprintf(stdout, "  [upstream-new] %-22s pinned=%s upstream=%s\n",
					pkg.ID, workspace.ShortHash(pkg.PinnedCommit), workspace.ShortHash(remoteHead))
			}
		} else if stdout != nil {
			fmt.Fprintf(stdout, "  [up-to-date]   %-22s (%s)\n", pkg.ID, workspace.ShortHash(remoteHead))
		}
	}

	// Bước 3: Nếu có phân khu References/{Companions,Upstream}, kiểm tra từng kho Git cục bộ so với nhánh gốc từ xa.
	if umbrella != "" {
		refUpdates := checkLocalReferenceRepos(ctx, umbrella, stdout)
		updates = append(updates, refUpdates...)
		saveUpstreamCache(umbrella, updates)
	}
	return updates, nil
}

// checkLocalReferenceRepos duyệt các kho Git con trong References/Companions và References/Upstream để phát hiện commit mới trên origin.
func checkLocalReferenceRepos(ctx context.Context, umbrella string, stdout io.Writer) []string {
	var updates []string
	// Quét lần lượt hai nhóm thư mục tham chiếu Companions và Upstream dưới gốc Workspace.
	for _, group := range []string{"Companions", "Upstream"} {
		groupDir := filepath.Join(umbrella, "References", group)
		entries, err := os.ReadDir(groupDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			repoDir := filepath.Join(groupDir, e.Name())
			if !dirExists(filepath.Join(repoDir, ".git")) {
				continue
			}
			localSHA, lErr := runGitCmd(ctx, repoDir, "rev-parse", "HEAD")
			originURL, oErr := runGitCmd(ctx, repoDir, "remote", "get-url", "origin")
			if lErr != nil || oErr != nil || strings.TrimSpace(originURL) == "" {
				continue
			}
			remoteSHA, rErr := queryRemoteHeadSHA(ctx, originURL, 8*time.Second)
			if rErr != nil || remoteSHA == "" {
				continue
			}
			label := "References/" + group + "/" + e.Name()
			if !strings.EqualFold(strings.TrimSpace(localSHA), remoteSHA) {
				updates = append(updates, fmt.Sprintf("%s (%s -> %s)", label, workspace.ShortHash(localSHA), workspace.ShortHash(remoteSHA)))
				if stdout != nil {
					fmt.Fprintf(stdout, "  [ref-outdated] %-38s local=%s upstream=%s\n",
						label, workspace.ShortHash(localSHA), workspace.ShortHash(remoteSHA))
				}
			} else if stdout != nil {
				fmt.Fprintf(stdout, "  [ref-current]  %-38s (%s)\n", label, workspace.ShortHash(localSHA))
			}
		}
	}
	return updates
}

// SyncUpstreamRepositories kéo bản cập nhật fast-forward cho References/* và đồng bộ nguyên tử sang .agents/ cùng Global Plugins.
func SyncUpstreamRepositories(ctx context.Context, root string, stdout io.Writer) error {
	// Bước 1: Định vị gốc Workspace đa dự án để cập nhật kho gốc References/* trước khi phân phối sang .agents/.
	umbrella := workspace.FindUmbrellaWorkspaceRoot(root)
	if umbrella == "" {
		return fmt.Errorf("no Umbrella Workspace (`%s` or `References/Companions`) found from %q; run `sen init --workspace-layout` on Workspace root first",
			workspace.UmbrellaMarkerFile, root)
	}

	// Bước 2: Kéo bản mới theo chế độ chỉ tiến (--ff-only) trên các kho Git sạch trong References/Companions và References/Upstream.
	for _, group := range []string{"Companions", "Upstream"} {
		groupDir := filepath.Join(umbrella, "References", group)
		entries, err := os.ReadDir(groupDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			repoDir := filepath.Join(groupDir, e.Name())
			if !dirExists(filepath.Join(repoDir, ".git")) {
				continue
			}
			syncSingleReferenceGitRepo(ctx, repoDir, "References/"+group+"/"+e.Name(), stdout)
		}
	}

	// Bước 3: Quét an toàn SKILL.md và đồng bộ nguyên tử (có .bak rollback) sang Workspace/.agents và Global Plugins.
	if _, err := SyncCompanionsFromReferences(umbrella, true, stdout); err != nil {
		return err
	}
	saveUpstreamCache(umbrella, nil)
	return nil
}

// syncSingleReferenceGitRepo cập nhật fast-forward một kho Git tham chiếu nếu cây làm việc sạch (bỏ qua an toàn nếu có sửa đổi cục bộ).
func syncSingleReferenceGitRepo(ctx context.Context, repoDir, label string, stdout io.Writer) {
	tctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	// Bỏ qua kho đang có tệp sửa dở để tuyệt đối không làm mất thay đổi cục bộ của người dùng.
	dirty, err := runGitCmd(tctx, repoDir, "status", "--porcelain")
	if err != nil || strings.TrimSpace(dirty) != "" {
		if stdout != nil {
			fmt.Fprintf(stdout, "  [skip-dirty]   %-38s (working tree has local changes)\n", label)
		}
		return
	}
	beforeSHA, _ := runGitCmd(tctx, repoDir, "rev-parse", "HEAD")
	if _, fErr := runGitCmd(tctx, repoDir, "fetch", "--prune", "origin"); fErr != nil {
		if stdout != nil {
			fmt.Fprintf(stdout, "  [fetch-skip]   %-38s (%v)\n", label, fErr)
		}
		return
	}
	if _, mErr := runGitCmd(tctx, repoDir, "merge", "--ff-only", "FETCH_HEAD"); mErr != nil {
		_, _ = runGitCmd(tctx, repoDir, "merge", "--ff-only")
	}
	afterSHA, _ := runGitCmd(tctx, repoDir, "rev-parse", "HEAD")
	if stdout != nil {
		if strings.EqualFold(strings.TrimSpace(beforeSHA), strings.TrimSpace(afterSHA)) {
			fmt.Fprintf(stdout, "  [up-to-date]   %-38s (%s)\n", label, workspace.ShortHash(afterSHA))
		} else {
			fmt.Fprintf(stdout, "  [updated]      %-38s %s -> %s\n",
				label, workspace.ShortHash(beforeSHA), workspace.ShortHash(afterSHA))
		}
	}
}

// SyncCompanionsFromReferences đồng bộ các gói đồng hành từ References/Companions (kèm gói nhúng Sen) sang .agents/ gốc và Global Plugins.
func SyncCompanionsFromReferences(umbrellaRoot string, syncGlobal bool, stdout io.Writer) ([]InstalledPackageResult, error) {
	// Bước 1: Kiểm tra và đồng bộ từng gói đồng hành có mặt trong References/Companions với cơ chế sao lưu hoàn tác .bak.
	var locked []InstalledPackageResult
	globalPlugins := ""
	if syncGlobal {
		globalPlugins = GlobalAntigravityPluginsDir()
	}

	for _, m := range coreCompanionMappings {
		refBase := filepath.Join(umbrellaRoot, "References", "Companions", m.RefDirName)
		if !dirExists(refBase) {
			continue
		}
		if err := validateSkillFilesSafe(refBase); err != nil {
			return locked, fmt.Errorf("blocked unsafe companion %s: %w", m.ID, err)
		}
		commitTag := readGitHeadOrLocalTag(refBase)
		wsSrc := refBase
		if m.AgentsSubSrc != "" {
			wsSrc = filepath.Join(refBase, filepath.FromSlash(m.AgentsSubSrc))
		}
		if !dirExists(wsSrc) {
			continue
		}
		wsDest := filepath.Join(umbrellaRoot, filepath.FromSlash(m.AgentsDest))
		treeHash, err := atomicCopyWithBackup(wsSrc, wsDest, commitTag)
		if err != nil {
			return locked, fmt.Errorf("sync %s to workspace .agents: %w", m.ID, err)
		}
		locked = append(locked, InstalledPackageResult{
			ID: m.ID, Pack: m.Pack, Status: "synced", SourceUsed: "references",
			Commit: commitTag, TreeHash: treeHash, Dest: m.AgentsDest,
		})
		if stdout != nil {
			fmt.Fprintf(stdout, "  [synced]      %-22s -> %s (%s)\n", m.ID, m.AgentsDest, workspace.ShortHash(commitTag))
		}
		if globalPlugins != "" {
			gSrc := refBase
			if m.GlobalSubSrc != "" {
				gSrc = filepath.Join(refBase, filepath.FromSlash(m.GlobalSubSrc))
			}
			gDest := filepath.Join(globalPlugins, m.GlobalDest)
			if dirExists(gSrc) && dirExists(gDest) {
				_, _ = atomicCopyWithBackup(gSrc, gDest, commitTag)
			}
		}
	}

	// Bước 2: Trích xuất thêm các gói kỹ năng nhúng cốt lõi (sen-dialectical, sen-skill-capture) vào .agents/ gốc và ghi sen.lock.json.
	manifest, err := LoadCatalogManifestWithOverrides()
	if err == nil {
		for _, pkg := range manifest.Packages {
			if pkg.Default && strings.EqualFold(pkg.SourceType, "embedded") {
				if res, eErr := installEmbeddedPackage(umbrellaRoot, pkg); eErr == nil {
					locked = append(locked, res)
				}
			}
		}
	}
	if len(locked) > 0 {
		if err := upsertWorkspaceLock(umbrellaRoot, locked); err != nil {
			return locked, err
		}
	}
	return locked, nil
}

// atomicCopyWithBackup sao lưu đích cũ sang .bak, chép cây thư mục mới, ghi dấu toàn vẹn và tự khôi phục .bak nếu xảy ra lỗi.
func atomicCopyWithBackup(srcDir, destAbs, commitTag string) (string, error) {
	bakAbs := destAbs + ".bak"
	_ = os.RemoveAll(bakAbs)

	hadBackup := false
	if dirExists(destAbs) {
		if err := os.Rename(destAbs, bakAbs); err != nil {
			return "", err
		}
		hadBackup = true
	}
	// Thực hiện sao chép sạch không kèm .git và khôi phục ngay bản .bak nếu chép hoặc ký băm thất bại.
	if err := copyDirectoryClean(srcDir, destAbs); err != nil {
		_ = os.RemoveAll(destAbs)
		if hadBackup {
			_ = os.Rename(bakAbs, destAbs)
		}
		return "", err
	}
	treeHash, err := writePackageIntegrityMarkers(destAbs, commitTag)
	if err != nil {
		_ = os.RemoveAll(destAbs)
		if hadBackup {
			_ = os.Rename(bakAbs, destAbs)
		}
		return "", err
	}
	if hadBackup {
		_ = os.RemoveAll(bakAbs)
	}
	return treeHash, nil
}

// validateSkillFilesSafe quét toàn bộ tệp SKILL.md trong gói đồng hành để chặn mẫu Prompt Injection hoặc tải shell độc hại.
func validateSkillFilesSafe(dir string) error {
	return filepath.WalkDir(dir, func(full string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(d.Name(), "SKILL.md") {
			return nil
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil
		}
		if m := reDangerousSkillInjection.FindString(string(raw)); m != "" {
			return fmt.Errorf("suspicious directive %q in %s", m, full)
		}
		return nil
	})
}

// queryRemoteHeadSHA truy vấn mã băm commit HEAD từ kho Git từ xa qua git ls-remote (chỉ chấp nhận HTTPS hoặc đường dẫn sentest).
func queryRemoteHeadSHA(ctx context.Context, repoURL string, timeout time.Duration) (string, error) {
	cleanURL := strings.TrimSpace(repoURL)
	if cleanURL == "" || strings.HasPrefix(cleanURL, "-") {
		return "", fmt.Errorf("invalid repository URL %q", repoURL)
	}
	allowLocal := packageURLOverridesEnv() != ""
	if !allowLocal && !strings.HasPrefix(strings.ToLower(cleanURL), "https://") {
		return "", fmt.Errorf("non-HTTPS repository URL %q blocked", cleanURL)
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := []string{"ls-remote", "--", cleanURL, "HEAD"}
	if allowLocal {
		args = append([]string{"-c", "protocol.file.allow=always"}, args...)
	}
	out, err := runGitCmd(tctx, "", args...)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(out)
	if len(fields) == 0 || len(fields[0]) < 7 {
		return "", fmt.Errorf("empty ls-remote response")
	}
	return strings.ToLower(strings.TrimSpace(fields[0])), nil
}

// readGitHeadOrLocalTag trả về mã commit HEAD 40 ký tự của kho tham chiếu cục bộ (hoặc nhãn dự phòng nếu không có .git).
func readGitHeadOrLocalTag(repoDir string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if sha, err := runGitCmd(ctx, repoDir, "rev-parse", "HEAD"); err == nil && len(strings.TrimSpace(sha)) >= 7 {
		return strings.ToLower(strings.TrimSpace(sha))
	}
	return "local-ref-" + workspace.CurrentVersion
}

// MaybeBuildPeriodicUpstreamNotice đọc hoặc làm mới bộ nhớ đệm 24h cho thông báo bản cập nhật thượng nguồn ở đầu phiên SessionStart.
func MaybeBuildPeriodicUpstreamNotice(root string) string {
	umbrella := workspace.FindUmbrellaWorkspaceRoot(root)
	if umbrella == "" {
		return ""
	}
	cachePath := filepath.Join(umbrella, ".agents", ".sen-upstream-cache.json")
	var st UpstreamCacheState
	// Ưu tiên dùng lại kết quả kiểm tra trong vòng 24 giờ gần nhất để không tốn thời gian chờ mạng ở mỗi phiên.
	if raw, err := os.ReadFile(cachePath); err == nil {
		if json.Unmarshal(raw, &st) == nil && st.CheckedAt != "" {
			if ts, pErr := time.Parse(time.RFC3339, st.CheckedAt); pErr == nil && time.Since(ts) < upstreamCheckTTL {
				return formatUpstreamNoticeLine(st.AvailableUpdates)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	updates := checkLocalReferenceRepos(ctx, umbrella, nil)
	saveUpstreamCache(umbrella, updates)
	return formatUpstreamNoticeLine(updates)
}

// saveUpstreamCache ghi tệp bộ nhớ đệm kiểm tra thượng nguồn vào .agents/.sen-upstream-cache.json.
func saveUpstreamCache(umbrella string, updates []string) {
	if strings.TrimSpace(umbrella) == "" {
		return
	}
	cachePath := filepath.Join(umbrella, ".agents", ".sen-upstream-cache.json")
	_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
	raw, err := json.MarshalIndent(UpstreamCacheState{
		CheckedAt:        time.Now().UTC().Format(time.RFC3339),
		AvailableUpdates: updates,
	}, "", "  ")
	if err == nil {
		_ = os.WriteFile(cachePath, append(raw, '\n'), 0o644)
	}
}

// formatUpstreamNoticeLine định dạng dòng thông báo gọn 1 câu khi phát hiện các kho tham chiếu có bản cập nhật mới.
func formatUpstreamNoticeLine(updates []string) string {
	if len(updates) == 0 {
		return ""
	}
	return fmt.Sprintf("[SEN UPSTREAM NOTICE] %d reference/companion update(s) available: %s — run `sen init --update` to inspect or `sen init --sync-upstream` to sync.",
		len(updates), strings.Join(updates, "; "))
}
