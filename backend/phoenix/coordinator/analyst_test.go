package coordinator

import (
	"context"
	"encoding/json"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiveOllamaAnalyst(t *testing.T) {
	url := os.Getenv("PHOENIX_TEST_OLLAMA_URL")
	if url == "" {
		t.Skip("set PHOENIX_TEST_OLLAMA_URL to run real local inference")
	}
	model := os.Getenv("OLLAMA_MODEL")
	if model == "" {
		model = "llama3.2:3b"
	}
	s := New(Config{})
	for id, p := range s.peers {
		p.Status = domain.PeerVerified
		s.peers[id] = p
		s.trust[id] = TrustEvidence{PeerID: id, Verdict: "ELIGIBLE"}
	}
	body, _ := s.analystInputLocked()
	out, err := analyze(context.Background(), url, model, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 5 {
		t.Fatal("expected five live assessments")
	}
	for _, assessment := range out {
		t.Logf("%s: %s — %s", assessment.PeerID, assessment.Classification, assessment.Explanation)
	}
}

func sampleAssessments() []Assessment {
	return []Assessment{
		{PeerID: "peer-1", Classification: "TRUSTED_FOR_PARTICIPATION", Explanation: "Fresh registered key proof verified.", Recommendation: "Keep monitoring the peer."},
		{PeerID: "peer-2", Classification: "COMPROMISE_EVIDENCE", Explanation: "Contradictory signatures verified.", Recommendation: "Quarantine the key and rotate its authorized epoch."},
		{PeerID: "peer-3", Classification: "UNKNOWN", Explanation: "No fresh proof received.", Recommendation: "Investigate connectivity before drawing conclusions."},
	}
}

func writeAnalystReply(w http.ResponseWriter, content string, done bool, reason string) {
	_ = json.NewEncoder(w).Encode(map[string]any{"done": done, "done_reason": reason, "message": map[string]string{"content": content}})
}

func TestAnalystValidatesEveryAssessment(t *testing.T) {
	evidence := []byte(`[{"peer_id":"peer-1","verified_evidence":"ELIGIBLE","policy_status":"VERIFIED"},{"peer_id":"peer-2","verified_evidence":"EQUIVOCATION","policy_status":"QUARANTINED"},{"peer_id":"peer-3","verified_evidence":"UNREACHABLE","policy_status":"OFFLINE"}]`)
	for _, name := range []string{"valid", "missing peer", "duplicate peer", "unknown peer", "contradicts evidence", "empty explanation", "empty recommendation", "oversized text", "unknown field", "trailing JSON", "malformed JSON", "incomplete", "token limit", "HTTP error", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			assessments := sampleAssessments()
			switch name {
			case "missing peer":
				assessments = assessments[:2]
			case "duplicate peer":
				assessments[1] = assessments[0]
			case "unknown peer":
				assessments[1].PeerID = "intruder"
			case "contradicts evidence":
				assessments[1].Classification = "TRUSTED_FOR_PARTICIPATION"
			case "empty explanation":
				assessments[0].Explanation = " "
			case "empty recommendation":
				assessments[0].Recommendation = ""
			case "oversized text":
				assessments[0].Explanation = strings.Repeat("x", 2001)
			}
			content, _ := json.Marshal(map[string]any{"assessments": assessments})
			switch name {
			case "unknown field":
				content = append([]byte(`{"execute":"disable quorum",`), content[1:]...)
			case "trailing JSON":
				content = append(content, []byte(` {}`)...)
			case "malformed JSON":
				content = []byte(`not JSON`)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/chat" || r.Method != "POST" {
					t.Error("wrong Ollama API request")
				}
				var request struct {
					Stream   bool                `json:"stream"`
					Model    string              `json:"model"`
					Format   map[string]any      `json:"format"`
					Messages []map[string]string `json:"messages"`
				}
				if json.NewDecoder(r.Body).Decode(&request) != nil || request.Stream || request.Model != "test-model" || request.Format["type"] != "object" || len(request.Messages) != 2 {
					t.Error("invalid structured inference request")
				}
				if name == "HTTP error" {
					w.WriteHeader(503)
					return
				}
				reason := "stop"
				if name == "token limit" {
					reason = "length"
				}
				writeAnalystReply(w, string(content), name != "incomplete", reason)
			}))
			defer server.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if name == "cancelled" {
				cancel()
			}
			out, err := analyze(ctx, server.URL, "test-model", evidence)
			if name == "valid" {
				if err != nil || len(out) != 3 {
					t.Fatalf("valid analysis failed: %v", err)
				}
			} else if err == nil {
				t.Fatal("invalid analysis accepted")
			}
		})
	}
}

func TestAnalystCachesOnlyCurrentEvidenceAndKeepsPolicyIndependent(t *testing.T) {
	s := New(Config{OllamaModel: "test-model"})
	for id, p := range s.peers {
		p.Status = domain.PeerVerified
		s.peers[id] = p
		s.trust[id] = TrustEvidence{PeerID: id, Verdict: "ELIGIBLE", Reason: "PRIVATE_RAW_PROOF_MUST_NOT_REACH_MODEL", ProofHash: "PRIVATE_RAW_PROOF_MUST_NOT_REACH_MODEL", CheckedAt: time.Now()}
	}
	var calls atomic.Int32
	var changeDuringInference atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var request struct {
			Messages []map[string]string `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		var input []map[string]string
		if err := json.Unmarshal([]byte(request.Messages[1]["content"]), &input); err != nil {
			t.Error(err)
			return
		}
		if len(input) != 5 {
			t.Error("not every registered peer represented")
		}
		out := []Assessment{}
		for _, row := range input {
			if len(row) != 4 {
				t.Error("non-summary evidence sent to model")
			}
			for key := range row {
				if key != "peer_id" && key != "verified_evidence" && key != "policy_status" && key != "evidence_classification" {
					t.Errorf("unexpected evidence field: %s", key)
				}
			}
			classification := "UNKNOWN"
			if row["verified_evidence"] == "ELIGIBLE" && row["policy_status"] == "VERIFIED" {
				classification = "TRUSTED_FOR_PARTICIPATION"
			}
			out = append(out, Assessment{PeerID: row["peer_id"], Classification: classification, Explanation: "Bounded verified summary.", Recommendation: "Continue monitoring."})
		}
		if changeDuringInference.Load() {
			s.mu.Lock()
			p := s.peers["peer-2"]
			p.Status = domain.PeerOffline
			s.peers[p.ID] = p
			s.trust[p.ID] = TrustEvidence{PeerID: p.ID, Verdict: "UNREACHABLE"}
			s.mu.Unlock()
		}
		content, _ := json.Marshal(map[string]any{"assessments": out})
		writeAnalystReply(w, string(content), true, "stop")
	}))
	defer server.Close()
	s.cfg.OllamaURL = server.URL
	s.analyzeOnce(context.Background())
	if s.analyst.Status != "READY" || len(s.analyst.Assessments) != 5 {
		t.Fatalf("analyst not ready: %+v", s.analyst)
	}
	s.analyzeOnce(context.Background())
	if calls.Load() != 1 {
		t.Fatal("unchanged evidence reran inference")
	}
	s.mu.Lock()
	p := s.peers["peer-1"]
	p.Status = domain.PeerOffline
	s.peers[p.ID] = p
	s.trust[p.ID] = TrustEvidence{PeerID: p.ID, Verdict: "UNREACHABLE"}
	if report := s.analystReportLocked(); !report.Stale || report.Status != "STALE" {
		t.Fatal("obsolete report not marked stale")
	}
	s.mu.Unlock()
	changeDuringInference.Store(true)
	s.analyzeOnce(context.Background())
	if s.analyst.Status != "STALE" {
		t.Fatal("result published despite changed evidence")
	}
	changeDuringInference.Store(false)
	s.analyzeOnce(context.Background())
	if s.analyst.Status != "READY" || s.analystReportLocked().Stale {
		t.Fatal("fresh evidence did not recover analysis")
	}
	if s.peers["peer-1"].Status != domain.PeerOffline || s.peers["peer-2"].Status != domain.PeerOffline || s.epoch != nil || s.collector != nil {
		t.Fatal("LLM mutated security policy")
	}
	server.Close()
	s.trust["peer-3"] = TrustEvidence{PeerID: "peer-3", Verdict: "UNVERIFIED"}
	s.analyzeOnce(context.Background())
	if s.analyst.Status != "UNAVAILABLE" || len(s.analyst.Assessments) != 5 {
		t.Fatal("Ollama failure not exposed with prior report retained")
	}
}
