// Package ci cung cấp kho quy chuẩn nhúng SEN-STD-CI-001 cho tự động hóa Git Push Trust-Once và vòng Auto-Fix CI giới hạn.
package ci

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// StandardID định danh mã quy chuẩn tự động hóa Git/CI cấp hệ thống của Sen-VN.
	StandardID = "SEN-STD-CI-001"
	// BundledLatestVersion là phiên bản quy chuẩn Git/CI mới nhất được nhúng trong binary.
	BundledLatestVersion = "1.0.0"
)

//go:embed CI_CHANGELOG.md versions/*
var embeddedAssets embed.FS

// RuleSpec mô tả một điều khoản kiểm soát Git/CI trong manifest.json.
type RuleSpec struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

// Rulepack lưu cấu hình phiên bản chuẩn SEN-STD-CI-001 (ngưỡng vòng sửa CI, nhánh bảo vệ, mẫu tệp cấm stage).
type Rulepack struct {
	StandardID             string     `json:"standard_id"`
	Version                string     `json:"version"`
	Title                  string     `json:"title"`
	MaxCIRepairRounds      int        `json:"max_ci_repair_rounds"`
	ProtectedBranches      []string   `json:"protected_branches"`
	ForbiddenStagePatterns []string   `json:"forbidden_stage_patterns"`
	Rules                  []RuleSpec `json:"rules"`
}

// cleanVersion chuẩn hóa chuỗi phiên bản bằng cách loại bỏ khoảng trắng và tiền tố chữ v.
func cleanVersion(ver string) string {
	return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(ver), "v"), "V")
}

// LoadRulepack nạp tệp manifest.json của phiên bản SEN-STD-CI-001 từ tài nguyên nhúng.
func LoadRulepack(version string) (*Rulepack, error) {
	ver := cleanVersion(version)
	if ver == "" {
		ver = BundledLatestVersion
	}
	raw, err := embeddedAssets.ReadFile("versions/v" + ver + "/manifest.json")
	if err != nil {
		return nil, fmt.Errorf("CI rulepack v%s not found: %w", ver, err)
	}
	var rp Rulepack
	if err := json.Unmarshal(raw, &rp); err != nil {
		return nil, fmt.Errorf("parse CI rulepack v%s: %w", ver, err)
	}
	return &rp, nil
}

// LoadStandardMarkdown đọc toàn văn tài liệu chuẩn SEN-STD-CI-001 theo phiên bản yêu cầu.
func LoadStandardMarkdown(version string) (string, error) {
	ver := cleanVersion(version)
	if ver == "" {
		ver = BundledLatestVersion
	}
	raw, err := embeddedAssets.ReadFile("versions/v" + ver + "/standard.md")
	if err != nil {
		return "", fmt.Errorf("CI standard.md v%s not found: %w", ver, err)
	}
	return string(raw), nil
}

// ChangelogMarkdown trả về nội dung nhật ký phiên bản của chuẩn SEN-STD-CI-001.
func ChangelogMarkdown() string {
	raw, _ := embeddedAssets.ReadFile("CI_CHANGELOG.md")
	return string(raw)
}
