// Package comment cung cấp kho quy chuẩn SEN-STD-CODE-001 nhúng và bộ kiểm định comment mã nguồn diff-aware cho Go/TS/JS/Python.
package comment

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// StandardID định danh mã quy chuẩn comment mã nguồn cấp hệ thống của Sen-VN.
	StandardID = "SEN-STD-CODE-001"
	// BundledLatestVersion là phiên bản quy chuẩn comment mới nhất được nhúng trong binary.
	BundledLatestVersion = "1.0.0"
)

//go:embed CODE_CHANGELOG.md versions/*
var embeddedAssets embed.FS

// Thresholds chứa các ngưỡng định lượng được ghim trong manifest.json của chuẩn comment.
type Thresholds struct {
	FileHeaderMinChars      int `json:"file_header_min_chars"`
	MinFuncBodyLines        int `json:"min_func_body_lines"`
	BlockCommentLineThresh  int `json:"block_comment_line_threshold"`
	ComplexBlockMinLines    int `json:"complex_block_min_lines"`
	ComplexNestingDepth     int `json:"complex_nesting_depth"`
	MinMeaningfulAlnumChars int `json:"min_meaningful_alnum_chars"`
	MinNonEchoChars         int `json:"min_non_echo_chars"`
}

// RuleSpec mô tả một điều khoản kiểm định comment trong manifest.json.
type RuleSpec struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

// Rulepack lưu toàn bộ cấu hình và ngưỡng kiểm định của một phiên bản SEN-STD-CODE-001.
type Rulepack struct {
	StandardID        string     `json:"standard_id"`
	Version           string     `json:"version"`
	Title             string     `json:"title"`
	AppliesToProfiles []string   `json:"applies_to_profiles"`
	Thresholds        Thresholds `json:"thresholds"`
	Rules             []RuleSpec `json:"rules"`
}

// cleanVersion chuẩn hóa chuỗi phiên bản bằng cách loại bỏ khoảng trắng và tiền tố chữ v.
func cleanVersion(ver string) string {
	return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(ver), "v"), "V")
}

// LoadRulepack nạp cấu hình manifest.json của phiên bản SEN-STD-CODE-001 chỉ định từ tài nguyên nhúng.
func LoadRulepack(version string) (*Rulepack, error) {
	ver := cleanVersion(version)
	if ver == "" {
		ver = BundledLatestVersion
	}
	raw, err := embeddedAssets.ReadFile("versions/v" + ver + "/manifest.json")
	if err != nil {
		return nil, fmt.Errorf("comment rulepack v%s not found: %w", ver, err)
	}
	var rp Rulepack
	if err := json.Unmarshal(raw, &rp); err != nil {
		return nil, fmt.Errorf("parse comment rulepack v%s: %w", ver, err)
	}
	return &rp, nil
}

// LoadStandardMarkdown đọc toàn văn tài liệu chuẩn SEN-STD-CODE-001 theo phiên bản yêu cầu.
func LoadStandardMarkdown(version string) (string, error) {
	ver := cleanVersion(version)
	if ver == "" {
		ver = BundledLatestVersion
	}
	raw, err := embeddedAssets.ReadFile("versions/v" + ver + "/standard.md")
	if err != nil {
		return "", fmt.Errorf("comment standard.md v%s not found: %w", ver, err)
	}
	return string(raw), nil
}

// ChangelogMarkdown trả về nội dung nhật ký phiên bản của chuẩn SEN-STD-CODE-001.
func ChangelogMarkdown() string {
	raw, _ := embeddedAssets.ReadFile("CODE_CHANGELOG.md")
	return string(raw)
}
