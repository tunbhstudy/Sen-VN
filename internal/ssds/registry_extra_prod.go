//go:build !sentest

package ssds

// extraVersionsDir luôn trả về chuỗi rỗng trên binary phát hành production (vô hiệu hóa cửa sau qua biến môi trường).
func extraVersionsDir() string {
	return ""
}
