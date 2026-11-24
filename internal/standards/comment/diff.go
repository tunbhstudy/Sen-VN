// Tệp diff.go tính tập hợp số dòng bị thêm mới hoặc chỉnh sửa giữa bản chụp snapshot trước task và nội dung hiện tại.
package comment

import "strings"

// normalizeLines chuẩn hóa ký tự xuống dòng CRLF/CR về LF và tách thành mảng từng dòng.
func normalizeLines(src string) []string {
	if src == "" {
		return nil
	}
	norm := strings.ReplaceAll(strings.ReplaceAll(src, "\r\n", "\n"), "\r", "\n")
	return strings.Split(norm, "\n")
}

// computeChangedLines trả về bản đồ số dòng (đánh số từ 1) trong newSrc đã được thêm mới hoặc sửa đổi so với oldSrc.
func computeChangedLines(oldSrc, newSrc string) map[int]bool {
	newLines := normalizeLines(newSrc)
	changed := make(map[int]bool, len(newLines))
	if oldSrc == "" {
		for i := 1; i <= len(newLines); i++ {
			changed[i] = true
		}
		return changed
	}
	oldLines := normalizeLines(oldSrc)

	// Bỏ qua phần tiền tố và hậu tố giống nhau tuyệt đối để giảm kích thước bảng LCS cho tệp lớn.
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	oldEnd := len(oldLines)
	newEnd := len(newLines)
	for oldEnd > prefix && newEnd > prefix && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}

	subOld := oldLines[prefix:oldEnd]
	subNew := newLines[prefix:newEnd]
	if len(subNew) == 0 {
		return changed
	}
	// Nếu đoạn khác biệt quá lớn (> 2000 dòng mỗi bên), đánh dấu toàn bộ đoạn giữa là đã thay đổi để giữ tốc độ O(N).
	if len(subOld)*len(subNew) > 4_000_000 {
		for i := prefix + 1; i <= newEnd; i++ {
			changed[i] = true
		}
		return changed
	}

	// Tính ma trận LCS cơ bản để xác định chính xác các dòng trong subNew không khớp với subOld.
	m, n := len(subOld), len(subNew)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if subOld[i] == subNew[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	// Truy vết đường đi LCS: mọi bước tăng j không trùng dòng là dòng mới/đã chỉnh sửa trong newSrc.
	i, j := 0, 0
	for i < m && j < n {
		if subOld[i] == subNew[j] {
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			i++
		} else {
			changed[prefix+j+1] = true
			j++
		}
	}
	for j < n {
		changed[prefix+j+1] = true
		j++
	}
	return changed
}

// rangeOverlapsChanged kiểm tra khoảng dòng [startLine, endLine] có giao với ít nhất một dòng thay đổi hay không.
func rangeOverlapsChanged(changed map[int]bool, startLine, endLine int) bool {
	if len(changed) == 0 {
		return false
	}
	for ln := startLine; ln <= endLine; ln++ {
		if changed[ln] {
			return true
		}
	}
	return false
}
