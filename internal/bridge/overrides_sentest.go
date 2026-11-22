//go:build sentest

package bridge

import (
	"os"
	"strings"
)

// packageURLOverridesEnv chỉ hoạt động khi biên dịch với -tags=sentest phục vụ E2E test.
func packageURLOverridesEnv() string {
	return strings.TrimSpace(os.Getenv("SEN_PACKAGE_URL_OVERRIDES"))
}

// updateAPIURLEnv chỉ hoạt động khi biên dịch với -tags=sentest phục vụ E2E test.
func updateAPIURLEnv() string {
	return strings.TrimSpace(os.Getenv("SEN_UPDATE_API_URL"))
}

// toolchainURLOverridesEnv chỉ hoạt động khi biên dịch với -tags=sentest phục vụ test mock HTTPS server.
func toolchainURLOverridesEnv() string {
	return strings.TrimSpace(os.Getenv("SEN_TOOLCHAIN_URL_OVERRIDES"))
}
