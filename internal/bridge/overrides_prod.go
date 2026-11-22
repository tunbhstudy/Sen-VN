//go:build !sentest

package bridge

// packageURLOverridesEnv luôn trả về chuỗi rỗng trên binary phát hành production.
func packageURLOverridesEnv() string { return "" }

// updateAPIURLEnv luôn trả về chuỗi rỗng trên binary phát hành production.
func updateAPIURLEnv() string { return "" }

// toolchainURLOverridesEnv luôn trả về chuỗi rỗng trên binary phát hành production.
func toolchainURLOverridesEnv() string { return "" }
