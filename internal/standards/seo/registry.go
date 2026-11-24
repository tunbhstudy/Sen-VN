// Package seo cung cấp kho quy chuẩn SEN-STD-SEO-001 nhúng và bộ kiểm định tĩnh chuẩn SEO cho các dự án Web.
package seo

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// StandardID định danh mã quy chuẩn SEO Web cấp hệ thống của Sen-VN.
	StandardID = "SEN-STD-SEO-001"
	// BundledLatestVersion là phiên bản quy chuẩn SEO mới nhất được nhúng trong binary.
	BundledLatestVersion = "1.0.0"
)

//go:embed SEO_CHANGELOG.md versions/*
var embeddedAssets embed.FS

// RuleSpec mô tả một điều khoản kiểm định SEO cụ thể trong manifest.json.
type RuleSpec struct {
	ID       string `json:"id"`
	Group    string `json:"group"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

// Rulepack chứa cấu hình toàn bộ quy tắc của một phiên bản SEN-STD-SEO-001.
type Rulepack struct {
	StandardID        string     `json:"standard_id"`
	Version           string     `json:"version"`
	Title             string     `json:"title"`
	AppliesToProfiles []string   `json:"applies_to_profiles"`
	Rules             []RuleSpec `json:"rules"`
}

// cleanVersion chuẩn hóa chuỗi phiên bản bằng cách loại bỏ khoảng trắng và tiền tố chữ v.
func cleanVersion(ver string) string {
	return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(ver), "v"), "V")
}

// LoadRulepack nạp tệp manifest.json của phiên bản SEN-STD-SEO-001 chỉ định từ tài nguyên nhúng.
func LoadRulepack(version string) (*Rulepack, error) {
	ver := cleanVersion(version)
	if ver == "" {
		ver = BundledLatestVersion
	}
	raw, err := embeddedAssets.ReadFile("versions/v" + ver + "/manifest.json")
	if err != nil {
		return nil, fmt.Errorf("SEO rulepack v%s not found: %w", ver, err)
	}
	var rp Rulepack
	if err := json.Unmarshal(raw, &rp); err != nil {
		return nil, fmt.Errorf("parse SEO rulepack v%s: %w", ver, err)
	}
	return &rp, nil
}

// LoadStandardMarkdown đọc toàn văn tài liệu chuẩn SEN-STD-SEO-001 theo phiên bản yêu cầu.
func LoadStandardMarkdown(version string) (string, error) {
	ver := cleanVersion(version)
	if ver == "" {
		ver = BundledLatestVersion
	}
	raw, err := embeddedAssets.ReadFile("versions/v" + ver + "/standard.md")
	if err != nil {
		return "", fmt.Errorf("SEO standard.md v%s not found: %w", ver, err)
	}
	return string(raw), nil
}

// ChangelogMarkdown trả về nội dung nhật ký phiên bản của chuẩn SEN-STD-SEO-001.
func ChangelogMarkdown() string {
	raw, _ := embeddedAssets.ReadFile("SEO_CHANGELOG.md")
	return string(raw)
}
