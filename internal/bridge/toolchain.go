// Tệp toolchain.go cung cấp trình tự động tải & cài đặt Toolchain Portable chính chủ (Go, Node, Python, FFmpeg) qua HTTPS + SHA-256 + Anti-Zip-Slip.
package bridge

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// ToolchainCatalog ánh xạ tệp danh mục nhúng embedded_packs/toolchains.lock.json.
type ToolchainCatalog struct {
	Version    string          `json:"version"`
	Toolchains []ToolchainSpec `json:"toolchains"`
}

// ToolchainSpec mô tả phiên bản ghim, tên binary kiểm tra và danh sách URL+SHA256 theo từng cặp OS/Arch.
type ToolchainSpec struct {
	ID           string                       `json:"id"`
	Name         string                       `json:"name"`
	Version      string                       `json:"version"`
	Binary       string                       `json:"binary"`
	StripTopDir  bool                         `json:"stripTopDir"`
	BinSubdir    string                       `json:"binSubdir"`
	WinBinSubdir string                       `json:"winBinSubdir,omitempty"`
	Platforms    map[string]ToolchainArtifact `json:"platforms"`
}

// ToolchainArtifact mô tả tệp nén tải về kèm mã băm SHA-256 bắt buộc.
type ToolchainArtifact struct {
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Archive string `json:"archive"` // "zip" | "tar.gz"
}

// ToolchainInstallResult báo cáo kết quả cài đặt hoặc bỏ qua cho từng toolchain.
type ToolchainInstallResult struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Status  string `json:"status"` // "installed" | "exists_system" | "exists_managed"
	BinDir  string `json:"bin_dir"`
}

// UserToolchainsBaseDir trả về thư mục cài đặt toolchain portable cấp user (ngoài workspace & ngoài %TEMP%).
func UserToolchainsBaseDir() (string, error) {
	if runtime.GOOS == "windows" {
		if la := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); la != "" {
			return filepath.Join(la, "sen-vn", "toolchains"), nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("cannot determine user home directory for toolchains")
	}
	return filepath.Join(home, ".local", "share", "sen-vn", "toolchains"), nil
}

// LoadToolchainCatalog đọc danh mục toolchain nhúng và áp dụng override trong chế độ sentest (nếu có).
func LoadToolchainCatalog() (*ToolchainCatalog, error) {
	raw, err := embeddedPacksFS.ReadFile("embedded_packs/toolchains.lock.json")
	if err != nil {
		return nil, fmt.Errorf("read embedded toolchains.lock.json: %w", err)
	}
	var cat ToolchainCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("parse toolchains.lock.json: %w", err)
	}
	if ovRaw := toolchainURLOverridesEnv(); ovRaw != "" {
		var overrides map[string]ToolchainArtifact
		if err := json.Unmarshal([]byte(ovRaw), &overrides); err != nil {
			return nil, fmt.Errorf("invalid SEN_TOOLCHAIN_URL_OVERRIDES: %w", err)
		}
		plat := runtime.GOOS + "/" + runtime.GOARCH
		for i := range cat.Toolchains {
			if ov, ok := overrides[cat.Toolchains[i].ID]; ok {
				if cat.Toolchains[i].Platforms == nil {
					cat.Toolchains[i].Platforms = make(map[string]ToolchainArtifact)
				}
				cat.Toolchains[i].Platforms[plat] = ov
			}
		}
	}
	return &cat, nil
}

// FormatToolchainsCatalog in trạng thái cài đặt hiện tại của các toolchain hỗ trợ (--install-toolchain list).
func FormatToolchainsCatalog() string {
	cat, err := LoadToolchainCatalog()
	if err != nil {
		return "Error loading toolchains catalog: " + err.Error() + "\n"
	}
	baseDir, _ := UserToolchainsBaseDir()
	var b strings.Builder
	b.WriteString("=== SEN-VN PORTABLE TOOLCHAIN CATALOG (`sen init --install-toolchain <auto|go,node,python,ffmpeg>`) ===\n")
	for _, tc := range cat.Toolchains {
		status := "missing"
		if managedBin, ok := findManagedToolchainBin(baseDir, tc); ok {
			status = "installed (sen-managed: " + managedBin + ")"
		} else if sysPath, lErr := exec.LookPath(tc.Binary); lErr == nil {
			status = "installed (system: " + sysPath + ")"
		}
		fmt.Fprintf(&b, "  - %-8s v%-8s %-26s [%s]\n", tc.ID, tc.Version, tc.Name, status)
	}
	return b.String()
}

// InstallToolchains tự động phát hiện hoặc cài đặt các toolchain được yêu cầu qua HTTPS + SHA-256 vào thư mục cấp user.
func InstallToolchains(ctx context.Context, root, specCSV string, stdout io.Writer) ([]ToolchainInstallResult, error) {
	cat, err := LoadToolchainCatalog()
	if err != nil {
		return nil, err
	}
	baseDir, err := UserToolchainsBaseDir()
	if err != nil {
		return nil, err
	}
	return InstallToolchainsToDir(ctx, root, baseDir, specCSV, cat, http.DefaultClient, stdout)
}

// InstallToolchainsToDir cho phép chỉ định thư mục đích và HTTP client tùy chỉnh (phục vụ kiểm thử với mock HTTPS server).
func InstallToolchainsToDir(
	ctx context.Context,
	root, baseDir, specCSV string,
	cat *ToolchainCatalog,
	client *http.Client,
	stdout io.Writer,
) ([]ToolchainInstallResult, error) {
	if client == nil {
		client = http.DefaultClient
	}
	selected, err := selectToolchains(root, cat.Toolchains, specCSV)
	if err != nil {
		return nil, err
	}
	if len(selected) == 0 {
		if stdout != nil {
			fmt.Fprintln(stdout, "No missing project toolchains detected.")
		}
		return nil, nil
	}

	plat := runtime.GOOS + "/" + runtime.GOARCH
	var results []ToolchainInstallResult
	for _, tc := range selected {
		if binDir, ok := findManagedToolchainBin(baseDir, tc); ok {
			res := ToolchainInstallResult{ID: tc.ID, Version: tc.Version, Status: "exists_managed", BinDir: binDir}
			results = append(results, res)
			if stdout != nil {
				fmt.Fprintf(stdout, "  [exists]    %-8s v%-8s (sen-managed: %s)\n", tc.ID, tc.Version, binDir)
			}
			continue
		}
		if sysPath, lErr := exec.LookPath(tc.Binary); lErr == nil && toolchainURLOverridesEnv() == "" {
			res := ToolchainInstallResult{ID: tc.ID, Version: tc.Version, Status: "exists_system", BinDir: filepath.Dir(sysPath)}
			results = append(results, res)
			if stdout != nil {
				fmt.Fprintf(stdout, "  [exists]    %-8s (system: %s)\n", tc.ID, sysPath)
			}
			continue
		}
		art, ok := tc.Platforms[plat]
		if !ok {
			return results, fmt.Errorf("toolchain %q does not have an official portable build configured for %s", tc.ID, plat)
		}
		binDir, iErr := downloadVerifyAndExtractToolchain(ctx, baseDir, tc, art, client)
		if iErr != nil {
			return results, iErr
		}
		res := ToolchainInstallResult{ID: tc.ID, Version: tc.Version, Status: "installed", BinDir: binDir}
		results = append(results, res)
		if stdout != nil {
			fmt.Fprintf(stdout, "  [installed] %-8s v%-8s -> %s\n", tc.ID, tc.Version, binDir)
		}
	}
	return results, nil
}

func selectToolchains(root string, all []ToolchainSpec, specCSV string) ([]ToolchainSpec, error) {
	byID := make(map[string]ToolchainSpec, len(all))
	for _, tc := range all {
		byID[strings.ToLower(tc.ID)] = tc
	}
	var out []ToolchainSpec
	seen := make(map[string]bool)
	add := func(id string) error {
		tc, ok := byID[strings.ToLower(id)]
		if !ok {
			return fmt.Errorf("unknown toolchain %q (supported: go, node, python, ffmpeg; run `sen init --install-toolchain list`)", id)
		}
		if !seen[tc.ID] {
			seen[tc.ID] = true
			out = append(out, tc)
		}
		return nil
	}

	for _, raw := range strings.Split(specCSV, ",") {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		if tok == "auto" {
			for _, detected := range detectNeededToolchains(root) {
				_ = add(detected)
			}
			continue
		}
		if err := add(tok); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func detectNeededToolchains(root string) []string {
	var needed []string
	hasFile := func(name string) bool {
		info, err := os.Stat(filepath.Join(root, name))
		return err == nil && !info.IsDir()
	}
	if hasFile("go.mod") {
		needed = append(needed, "go")
	}
	if hasFile("package.json") {
		needed = append(needed, "node")
	}
	if hasFile("pyproject.toml") || hasFile("requirements.txt") || hasFile("pytest.ini") {
		needed = append(needed, "python")
	}
	prof := workspace.DetectDomainProfile(root)
	if prof == "video" || prof == "media" {
		needed = append(needed, "ffmpeg")
	}
	return needed
}

func findManagedToolchainBin(baseDir string, tc ToolchainSpec) (string, bool) {
	if baseDir == "" {
		return "", false
	}
	installDir := filepath.Join(baseDir, tc.ID, tc.Version)
	sub := tc.BinSubdir
	if runtime.GOOS == "windows" && tc.WinBinSubdir != "" {
		sub = tc.WinBinSubdir
	}
	binDir := installDir
	if sub != "" {
		binDir = filepath.Join(installDir, sub)
	}
	binName := tc.Binary
	if runtime.GOOS == "windows" && filepath.Ext(binName) == "" {
		binName += ".exe"
	}
	if info, err := os.Stat(filepath.Join(binDir, binName)); err == nil && !info.IsDir() {
		return binDir, true
	}
	if info, err := os.Stat(filepath.Join(installDir, binName)); err == nil && !info.IsDir() {
		return installDir, true
	}
	return "", false
}

// downloadVerifyAndExtractToolchain tải qua HTTPS, kiểm chứng SHA-256 bắt buộc và giải nén nguyên tử có chống Zip Slip.
func downloadVerifyAndExtractToolchain(
	ctx context.Context,
	baseDir string,
	tc ToolchainSpec,
	art ToolchainArtifact,
	client *http.Client,
) (string, error) {
	u := strings.TrimSpace(art.URL)
	if !strings.HasPrefix(strings.ToLower(u), "https://") {
		return "", fmt.Errorf("toolchain %s: non-HTTPS download URL %q is forbidden", tc.ID, u)
	}
	wantSum := strings.ToLower(strings.TrimSpace(art.SHA256))
	if len(wantSum) != 64 {
		return "", fmt.Errorf("toolchain %s: missing valid 64-char SHA-256 checksum", tc.ID)
	}

	tctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(tctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Sen-VN/"+workspace.CurrentVersion)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download toolchain %s: %w", tc.ID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download toolchain %s: HTTP %d", tc.ID, resp.StatusCode)
	}

	tmpArchive, err := os.CreateTemp("", "sen-tc-*.archive")
	if err != nil {
		return "", err
	}
	tmpPath := tmpArchive.Name()
	defer func() {
		_ = tmpArchive.Close()
		_ = os.Remove(tmpPath)
	}()

	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpArchive, hasher), resp.Body); err != nil {
		return "", fmt.Errorf("stream toolchain %s: %w", tc.ID, err)
	}
	if err := tmpArchive.Close(); err != nil {
		return "", err
	}
	gotSum := hex.EncodeToString(hasher.Sum(nil))
	if gotSum != wantSum {
		return "", fmt.Errorf("toolchain %s SHA-256 verification FAILED: expected %s, got %s", tc.ID, wantSum, gotSum)
	}

	destDir := filepath.Join(baseDir, tc.ID, tc.Version)
	tmpExtract := destDir + ".tmp"
	_ = os.RemoveAll(tmpExtract)
	if err := os.MkdirAll(tmpExtract, 0o755); err != nil {
		return "", err
	}

	var exErr error
	switch strings.ToLower(strings.TrimSpace(art.Archive)) {
	case "zip":
		exErr = extractZipSafe(tmpPath, tmpExtract, tc.StripTopDir)
	case "tar.gz", "tgz":
		exErr = extractTarGzSafe(tmpPath, tmpExtract, tc.StripTopDir)
	default:
		exErr = fmt.Errorf("unsupported archive format %q", art.Archive)
	}
	if exErr != nil {
		_ = os.RemoveAll(tmpExtract)
		return "", fmt.Errorf("extract toolchain %s: %w", tc.ID, exErr)
	}

	_ = os.RemoveAll(destDir)
	if err := os.MkdirAll(filepath.Dir(destDir), 0o755); err != nil {
		_ = os.RemoveAll(tmpExtract)
		return "", err
	}
	if err := os.Rename(tmpExtract, destDir); err != nil {
		_ = os.RemoveAll(tmpExtract)
		return "", err
	}
	if binDir, ok := findManagedToolchainBin(baseDir, tc); ok {
		return binDir, nil
	}
	return destDir, nil
}

// sanitizeArchiveEntryPath chặn tuyệt đối lỗ hổng Zip Slip (../) và đường dẫn tuyệt đối khi giải nén.
func sanitizeArchiveEntryPath(destDir, rawName string, stripTop bool) (string, bool, error) {
	slash := filepath.ToSlash(strings.ReplaceAll(rawName, "\\", "/"))
	slash = strings.TrimPrefix(slash, "./")
	if strings.HasPrefix(slash, "/") || strings.Contains(slash, ":") {
		return "", false, fmt.Errorf("unsafe absolute archive path %q (Zip Slip blocked)", rawName)
	}
	parts := strings.Split(slash, "/")
	for _, p := range parts {
		if p == ".." {
			return "", false, fmt.Errorf("unsafe path traversal archive entry %q (Zip Slip blocked)", rawName)
		}
	}
	if stripTop {
		if len(parts) <= 1 {
			return "", false, nil
		}
		parts = parts[1:]
	}
	cleanRel := filepath.Clean(filepath.Join(parts...))
	if cleanRel == "." || cleanRel == "" {
		return "", false, nil
	}
	if cleanRel == ".." || strings.HasPrefix(filepath.ToSlash(cleanRel), "../") {
		return "", false, fmt.Errorf("archive entry %q escapes target directory", rawName)
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", false, err
	}
	target := filepath.Join(absDest, cleanRel)
	relCheck, err := filepath.Rel(absDest, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(filepath.ToSlash(relCheck), "../") {
		return "", false, fmt.Errorf("archive entry %q escapes target directory", rawName)
	}
	return target, true, nil
}

func extractZipSafe(archivePath, destDir string, stripTop bool) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		target, ok, err := sanitizeArchiveEntryPath(destDir, f.Name, stripTop)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode == 0 {
			mode = 0o755
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, rc)
		closeErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func extractTarGzSafe(archivePath, destDir string, stripTop bool) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			continue
		}
		target, ok, err := sanitizeArchiveEntryPath(destDir, hdr.Name, stripTop)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(hdr.Mode)
		if mode == 0 {
			mode = 0o755
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, tr)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
