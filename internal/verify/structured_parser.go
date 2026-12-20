// Tệp structured_parser.go triển khai cổng G5: phân tích kết quả kiểm thử có cấu trúc (`go test -json`, JUnit XML) và đối chiếu tên hàm test với mã nguồn thật trong kho.
package verify

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// StructuredTestReport tổng hợp số bài kiểm thử pass/skip/fail và danh sách tên test trích từ đầu ra có cấu trúc (G5).
type StructuredTestReport struct {
	Format    string
	Passed    int
	Skipped   int
	Failed    int
	TestNames []string
}

// goTestEvent ánh xạ một dòng JSON sự kiện do `go test -json` xuất ra.
type goTestEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
}

// ParseGoTestJSON phân tích luồng NDJSON của `go test -json`, tách biệt kết quả cấp hàm test với cấp gói và phát hiện tình huống toàn bộ test bị skip.
func ParseGoTestJSON(output string) (StructuredTestReport, bool) {
	rep := StructuredTestReport{Format: "go-test-json"}
	seen := map[string]bool{}
	validLines := 0
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 16*1024), 2*1024*1024)

	// Bước 1: Duyệt từng dòng JSON hợp lệ và đếm sự kiện pass/skip/fail ở cấp hàm Test (bỏ qua dòng không phải JSON).
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			continue
		}
		var ev goTestEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil || ev.Action == "" {
			continue
		}
		validLines++
		if strings.TrimSpace(ev.Test) == "" {
			continue
		}
		// Chỉ đếm hàm test gốc (loại trừ subtest dạng TestFoo/sub để tránh thổi phồng số lượng).
		rootName := ev.Test
		if idx := strings.IndexByte(rootName, '/'); idx > 0 {
			rootName = rootName[:idx]
		}
		switch ev.Action {
		case "pass":
			if !strings.Contains(ev.Test, "/") {
				rep.Passed++
			}
			if !seen[rootName] {
				seen[rootName] = true
				rep.TestNames = append(rep.TestNames, rootName)
			}
		case "skip":
			if !strings.Contains(ev.Test, "/") {
				rep.Skipped++
			}
		case "fail":
			if !strings.Contains(ev.Test, "/") {
				rep.Failed++
			}
		}
	}
	return rep, validLines > 0
}

// junitTestSuites ánh xạ phần tử gốc <testsuites> trong báo cáo JUnit XML.
type junitTestSuites struct {
	Suites []junitTestSuite `xml:"testsuite"`
}

// junitTestSuite ánh xạ một phần tử <testsuite> trong báo cáo JUnit XML.
type junitTestSuite struct {
	Cases []junitTestCase `xml:"testcase"`
}

// junitTestCase ánh xạ từng <testcase> kèm thẻ con <skipped>/<failure>/<error>.
type junitTestCase struct {
	Name    string    `xml:"name,attr"`
	Skipped *struct{} `xml:"skipped"`
	Failure *struct{} `xml:"failure"`
	Error   *struct{} `xml:"error"`
}

// ParseJUnitXML phân tích báo cáo JUnit XML (từ pytest, vitest, jest, dotnet) thành StructuredTestReport chuẩn (G5).
func ParseJUnitXML(xmlData []byte) (StructuredTestReport, bool) {
	rep := StructuredTestReport{Format: "junit-xml"}
	var suites []junitTestSuite
	var root junitTestSuites
	// Thử giải mã dạng <testsuites> bao ngoài trước, sau đó lùi về <testsuite> đơn lẻ.
	if err := xml.Unmarshal(xmlData, &root); err == nil && len(root.Suites) > 0 {
		suites = root.Suites
	} else {
		var single junitTestSuite
		if err2 := xml.Unmarshal(xmlData, &single); err2 != nil || len(single.Cases) == 0 {
			return rep, false
		}
		suites = []junitTestSuite{single}
	}
	seen := map[string]bool{}
	for _, s := range suites {
		for _, tc := range s.Cases {
			name := strings.TrimSpace(tc.Name)
			switch {
			case tc.Failure != nil || tc.Error != nil:
				rep.Failed++
			case tc.Skipped != nil:
				rep.Skipped++
			default:
				rep.Passed++
				if name != "" && !seen[name] {
					seen[name] = true
					rep.TestNames = append(rep.TestNames, name)
				}
			}
		}
	}
	return rep, (rep.Passed + rep.Skipped + rep.Failed) > 0
}

// VerifyTestNamesExist đối chiếu danh sách tên hàm kiểm thử được báo cáo với các tệp test có thật trong thư mục dự án (chặn bịa tên test).
func VerifyTestNamesExist(root string, testNames []string) (int, int) {
	if len(testNames) == 0 || strings.TrimSpace(root) == "" {
		return 0, len(testNames)
	}
	// Bước 1: Gom toàn bộ nội dung các tệp test thật trong kho (bỏ qua .git, node_modules, .sen, vendor).
	var corpus strings.Builder
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if name == ".git" || name == "node_modules" || name == ".sen" || name == "vendor" || name == ".cache" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rErr := filepath.Rel(root, p)
		if rErr != nil || !workspace.IsTestFile(rel) {
			return nil
		}
		if data, readErr := os.ReadFile(p); readErr == nil && len(data) <= 2*1024*1024 {
			corpus.Write(data)
			corpus.WriteByte('\n')
		}
		return nil
	})
	haystack := corpus.String()
	// Bước 2: Đếm số tên hàm kiểm thử thực sự xuất hiện trong mã nguồn test.
	matched := 0
	for _, name := range testNames {
		if name != "" && strings.Contains(haystack, name) {
			matched++
		}
	}
	return matched, len(testNames)
}
