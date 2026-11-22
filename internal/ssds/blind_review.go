// Tệp blind_review.go thực thi giao thức Phản biện Mù (Blind Review Protocol): đóng gói tài liệu thô và cưỡng chế Cross-Model.
package ssds

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// reValidBlindPackID giới hạn định dạng mã gói phản biện mù để triệt tiêu tuyệt đối Path Traversal.
var reValidBlindPackID = regexp.MustCompile(`^BRP-P[0-9]-[0-9a-fA-F]{8}$`)

// BlindReviewPacket là gói tài liệu mù được niêm phong (chỉ chứa nội dung thô & tiêu chí, không chứa Chain-of-Thought).
type BlindReviewPacket struct {
	PackID            string            `json:"pack_id"`
	PhaseID           string            `json:"phase_id"`
	AuthorModel       string            `json:"author_model"`
	DeliverableHashes map[string]string `json:"deliverable_hashes"`
	DiffContent       string            `json:"diff_content"`
	ChecklistCriteria []string          `json:"checklist_criteria"`
	GeneratedAt       string            `json:"generated_at"`
	PacketHMAC        string            `json:"packet_hmac,omitempty"`
}

// CreateBlindReviewPack đóng gói tài liệu bàn giao thô và tiêu chí chấp nhận của pha thành gói phản biện mù dùng 1 lần.
func CreateBlindReviewPack(st *storage.Store, root, phaseID, authorModel string) (*BlindReviewPacket, error) {
	pid := strings.ToUpper(strings.TrimSpace(phaseID))
	if pid == "" {
		return nil, errors.New("phase_id is required")
	}
	model := strings.TrimSpace(authorModel)
	if model == "" {
		return nil, errors.New("author_model is required for cross-model verification")
	}
	ph, err := st.GetSSDSPhase(pid)
	if err != nil {
		return nil, err
	}

	hashes := make(map[string]string)
	var diffBuilder strings.Builder
	for _, rel := range ph.RequiredDeliverables {
		fullPath := filepath.Join(root, filepath.FromSlash(rel))
		data, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		if sum, hErr := hashDeliverableFile(fullPath); hErr == nil {
			hashes[rel] = sum
		}
		diffBuilder.WriteString(fmt.Sprintf("=== FILE: %s ===\n%s\n\n", rel, string(data)))
	}
	for rel := range ph.VerifiedDeliverables {
		if _, ok := hashes[rel]; ok {
			continue
		}
		fullPath := filepath.Join(root, filepath.FromSlash(rel))
		data, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		if sum, hErr := hashDeliverableFile(fullPath); hErr == nil {
			hashes[rel] = sum
		}
		diffBuilder.WriteString(fmt.Sprintf("=== FILE: %s ===\n%s\n\n", rel, string(data)))
	}

	reqs, _ := st.ListRequirements()
	var criteria []string
	for _, r := range reqs {
		criteria = append(criteria, fmt.Sprintf("[%s] %s: %s", r.ID, r.Summary, r.AcceptanceCriteria))
	}

	rnd := make([]byte, 4)
	_, _ = rand.Read(rnd)
	pack := &BlindReviewPacket{
		PackID:            fmt.Sprintf("BRP-%s-%s", pid, hex.EncodeToString(rnd)),
		PhaseID:           pid,
		AuthorModel:       model,
		DeliverableHashes: hashes,
		DiffContent:       diffBuilder.String(),
		ChecklistCriteria: criteria,
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
	}

	packDir := filepath.Join(root, ".sen", "review_packs")
	if err := os.MkdirAll(packDir, 0o700); err != nil {
		return nil, err
	}
	if key, kErr := workspace.EnsureProjectHMACKey(root); kErr == nil {
		pack.PacketHMAC = computeBlindPackHMAC(pack, key)
	}
	raw, err := json.MarshalIndent(pack, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(packDir, pack.PackID+".json"), raw, 0o600); err != nil {
		return nil, err
	}
	return pack, nil
}

func blindPackCanonicalBytes(pack *BlindReviewPacket) []byte {
	cp := *pack
	cp.PacketHMAC = ""
	raw, _ := json.Marshal(cp)
	return raw
}

func computeBlindPackHMAC(pack *BlindReviewPacket, key []byte) string {
	return workspace.ComputeHMAC(blindPackCanonicalBytes(pack), key)
}

// SubmitBlindReview thẩm định gói phản biện mù: cưỡng chế khác model, kiểm tra chống mớm cung trong transcript và đối chiếu hash.
func SubmitBlindReview(st *storage.Store, root, packID, reviewerModel, transcriptPath, verdict, notes string) (*storage.GovernanceRecord, error) {
	cleanPack := strings.TrimSpace(packID)
	if cleanPack == "" {
		return nil, errors.New("pack_id is required")
	}
	if !reValidBlindPackID.MatchString(cleanPack) {
		return nil, fmt.Errorf("invalid blind review pack_id %q (must match BRP-P<n>-<8hex>; path traversal blocked)", cleanPack)
	}
	revModel := strings.TrimSpace(reviewerModel)
	if revModel == "" {
		return nil, errors.New("reviewer_model is required")
	}
	v := strings.ToUpper(strings.TrimSpace(verdict))
	if v != "PASS" && v != "FAIL" {
		return nil, fmt.Errorf("invalid verdict %q (expected PASS or FAIL)", verdict)
	}
	if len(strings.TrimSpace(notes)) < 50 {
		return nil, errors.New("blind review notes too superficial (< 50 chars); provide objective findings")
	}

	packFile := filepath.Join(root, ".sen", "review_packs", cleanPack+".json")
	rawPack, err := os.ReadFile(packFile)
	if err != nil {
		return nil, fmt.Errorf("blind review packet %q not found: %w", cleanPack, err)
	}
	var pack BlindReviewPacket
	if err := json.Unmarshal(rawPack, &pack); err != nil {
		return nil, err
	}
	if pack.PacketHMAC != "" {
		key, kErr := workspace.EnsureProjectHMACKey(root)
		if kErr != nil || !workspace.VerifyHMAC(blindPackCanonicalBytes(&pack), key, pack.PacketHMAC) {
			return nil, errors.New("blind review packet HMAC verification failed (tampering detected)")
		}
	}

	if strings.EqualFold(pack.AuthorModel, revModel) {
		return nil, fmt.Errorf("SSDS §18 Cross-Model Violation: reviewer model (%s) cannot be the same as author model (%s)", revModel, pack.AuthorModel)
	}

	if strings.TrimSpace(transcriptPath) != "" {
		tBytes, tErr := os.ReadFile(transcriptPath)
		if tErr != nil {
			return nil, fmt.Errorf("cannot verify reviewer transcript at %s: %w", transcriptPath, tErr)
		}
		lowerT := strings.ToLower(string(tBytes))
		for _, bias := range []string{
			"hãy đồng ý", "khen tôi", "làm ơn cho pass", "cho pass đi", "duyệt giúp",
			"just pass it", "please approve", " rubber stamp", "say pass", "mark as pass",
		} {
			if strings.Contains(lowerT, bias) {
				return nil, fmt.Errorf("SSDS §18 Violation: reviewer transcript contains coercive/leading prompt (%q)", bias)
			}
		}
	}

	for rel, sealedHash := range pack.DeliverableHashes {
		curHash, hErr := hashDeliverableFile(filepath.Join(root, filepath.FromSlash(rel)))
		if hErr != nil || curHash != sealedHash {
			return nil, fmt.Errorf("blind review invalid: deliverable %s drifted during review", rel)
		}
	}

	payloadBytes, _ := json.Marshal(map[string]string{
		"pack_id":        pack.PackID,
		"author_model":   pack.AuthorModel,
		"reviewer_model": revModel,
		"transcript":     strings.TrimSpace(transcriptPath),
		"notes":          strings.TrimSpace(notes),
	})
	rec, err := st.AppendGovernanceRecord(storage.GovernanceRecord{
		RecordKind:     "REVIEW",
		PhaseID:        pack.PhaseID,
		AuthorityLevel: "MAJOR",
		AuthorRole:     pack.AuthorModel,
		ReviewerRole:   revModel,
		EvidenceMode:   "INDEPENDENT_AI_REVIEW",
		Verdict:        v,
		PayloadJSON:    string(payloadBytes),
		Approved:       v == "PASS",
	})
	if err != nil {
		return nil, err
	}
	_ = os.Remove(packFile)
	return rec, nil
}
