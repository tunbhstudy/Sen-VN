//go:build sentest

package ssds

import (
	"os"
	"strings"
)

// extraVersionsDir cho phép đọc SEN_SSDS_EXTRA_VERSIONS_DIR chỉ khi biên dịch với build tag -tags=sentest cho kiểm thử E2E.
func extraVersionsDir() string {
	return strings.TrimSpace(os.Getenv(ExtraVersionsEnvVar))
}
