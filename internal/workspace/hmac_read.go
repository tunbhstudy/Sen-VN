// Tệp hmac_read.go cho gói khác đọc khóa HMAC đã có của dự án mà không tự sinh khóa mới (bên kiểm tra không được tạo khóa).
package workspace

// ReadProjectHMACKey trả về khóa HMAC hiện có của dự án root; lỗi nếu khóa chưa tồn tại (không bao giờ sinh khóa mới).
func ReadProjectHMACKey(root string) ([]byte, error) {
	return readExistingProjectHMACKey(root)
}
