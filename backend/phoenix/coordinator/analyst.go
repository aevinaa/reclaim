package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"
)

type Assessment struct {
	PeerID         string `json:"peer_id"`
	Classification string `json:"classification"`
	Explanation    string `json:"explanation"`
	Recommendation string `json:"recommendation"`
}
type AnalystReport struct {
	Status      string       `json:"status"`
	Model       string       `json:"model"`
	GeneratedAt time.Time    `json:"generated_at"`
	EvidenceAt  time.Time    `json:"evidence_at"`
	Assessments []Assessment `json:"assessments"`
	Error       string       `json:"error,omitempty"`
	LatencyMS   int64        `json:"latency_ms"`
	Stale       bool         `json:"stale"`
	fingerprint string
}

// Fingerprints exclude timestamps and random proofs so unchanged evidence does
// not cause repeated inference. Every registered peer is represented.
func (s *State) analystInputLocked() ([]byte, string) {
	input := []map[string]string{}
	for id, p := range s.peers {
		verdict := s.trust[id].Verdict
		if verdict == "" {
			verdict = "UNVERIFIED"
		}
		input = append(input, map[string]string{"peer_id": id, "verified_evidence": verdict, "policy_status": string(p.Status)})
	}
	sort.Slice(input, func(i, j int) bool { return input[i]["peer_id"] < input[j]["peer_id"] })
	body, _ := json.Marshal(input)
	return body, phoenixcrypto.Hash(body)
}

func (s *State) analystReportLocked() AnalystReport {
	report := s.analyst
	_, current := s.analystInputLocked()
	report.Stale = report.fingerprint != "" && report.fingerprint != current
	if report.Stale && report.Status == "READY" {
		report.Status = "STALE"
	}
	return report
}

func (s *State) analyzeOnce(ctx context.Context) {
	s.mu.Lock()
	body, fingerprint := s.analystInputLocked()
	if len(s.trust) == 0 || fingerprint == s.analyst.fingerprint && s.analyst.Status == "READY" {
		s.mu.Unlock()
		return
	}
	s.analyst.Status, s.analyst.Error = "ANALYZING", ""
	s.mu.Unlock()
	started := time.Now()
	assessments, err := analyze(ctx, s.cfg.OllamaURL, s.cfg.OllamaModel, body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	_, current := s.analystInputLocked()
	if current != fingerprint {
		// Never publish a result that became obsolete during inference.
		s.analyst.Status = "STALE"
		return
	}
	if err != nil {
		s.analyst.Status, s.analyst.Error = "UNAVAILABLE", err.Error()
		slog.Warn("analyst inference failed", "model", s.cfg.OllamaModel, "error", err)
		return
	}
	s.analyst = AnalystReport{Status: "READY", Model: s.cfg.OllamaModel, GeneratedAt: time.Now().UTC(), EvidenceAt: started.UTC(), Assessments: assessments, LatencyMS: time.Since(started).Milliseconds(), fingerprint: fingerprint}
	s.append("LLM_ANALYSIS_COMPLETED", "local-ollama", map[string]any{"model": s.cfg.OllamaModel, "reason": "Advisory analysis only; policy decisions use verified evidence", "evidence_fingerprint": fingerprint})
}

func (s *State) analyzeLoop(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.analyzeOnce(ctx)
	}
}

func analyze(ctx context.Context, baseURL, model string, evidence []byte) ([]Assessment, error) {
	var expected []map[string]string
	if json.Unmarshal(evidence, &expected) != nil || len(expected) == 0 {
		return nil, errors.New("invalid analyst evidence")
	}
	want := map[string]string{}
	peerIDs := []string{}
	for _, e := range expected {
		classification := "UNKNOWN"
		if e["verified_evidence"] == "EQUIVOCATION" {
			classification = "COMPROMISE_EVIDENCE"
		} else if e["verified_evidence"] == "ELIGIBLE" && e["policy_status"] == "VERIFIED" {
			classification = "TRUSTED_FOR_PARTICIPATION"
		}
		want[e["peer_id"]] = classification
		e["evidence_classification"] = classification
		peerIDs = append(peerIDs, e["peer_id"])
	}
	input, _ := json.Marshal(expected)
	schema := map[string]any{"type": "object", "properties": map[string]any{"assessments": map[string]any{"type": "array", "minItems": len(expected), "maxItems": len(expected), "items": map[string]any{"type": "object", "properties": map[string]any{
		"peer_id":        map[string]any{"type": "string", "enum": peerIDs},
		"classification": map[string]any{"type": "string", "enum": []string{"TRUSTED_FOR_PARTICIPATION", "COMPROMISE_EVIDENCE", "UNKNOWN"}},
		"explanation":    map[string]any{"type": "string", "minLength": 1, "maxLength": 500}, "recommendation": map[string]any{"type": "string", "minLength": 1, "maxLength": 500},
	}, "required": []string{"peer_id", "classification", "explanation", "recommendation"}, "additionalProperties": false}}}, "required": []string{"assessments"}, "additionalProperties": false}
	prompt := "You explain PhoenixMesh verifier evidence. Return one assessment per input peer. Copy peer_id exactly and copy evidence_classification exactly into classification; those values are determined by cryptographic policy. Write one short sentence (at most 20 words) each for explanation and recommendation. ELIGIBLE means fresh registered-key proof, not a malware-free host. EQUIVOCATION means conflicting signed statements: explain the proven key misuse and recommend quarantine and a fresh epoch. UNREACHABLE or UNVERIFIED is unknown, not proof of compromise. You cannot approve peers, execute actions, change policy, or lower quorum. Never claim malware detection or hardware attestation. Return only an object containing the assessments array with peer_id, classification, explanation, recommendation."
	body, _ := json.Marshal(map[string]any{"model": model, "stream": false, "format": schema, "keep_alive": "10m", "options": map[string]any{"temperature": 0, "num_predict": 1200, "num_ctx": 4096}, "messages": []map[string]string{{"role": "system", "content": prompt}, {"role": "user", "content": string(input)}}})
	callCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, errors.New("Local Ollama unreachable or inference timed out; deterministic protection remains active")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("Ollama returned HTTP %d; check configured model is installed", resp.StatusCode)
	}
	var result struct {
		Done       bool   `json:"done"`
		DoneReason string `json:"done_reason"`
		Message    struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 64<<10))
	if err = decoder.Decode(&result); err != nil || !result.Done || result.DoneReason == "length" || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("Incomplete Ollama response")
	}
	var parsed struct {
		Assessments []Assessment `json:"assessments"`
	}
	decoder = json.NewDecoder(strings.NewReader(result.Message.Content))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&parsed); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("Ollama response did not match assessment schema")
	}
	if len(parsed.Assessments) != len(want) {
		return nil, errors.New("Ollama omitted peers; retrying analysis")
	}
	for _, a := range parsed.Assessments {
		if want[a.PeerID] == "" {
			return nil, errors.New("Ollama returned an unknown or duplicate peer")
		}
		if a.Classification != want[a.PeerID] {
			return nil, fmt.Errorf("Ollama classification contradicts verified evidence for %s", a.PeerID)
		}
		if strings.TrimSpace(a.Explanation) == "" || strings.TrimSpace(a.Recommendation) == "" || len(a.Explanation) > 2000 || len(a.Recommendation) > 2000 {
			return nil, errors.New("Ollama returned invalid assessment fields")
		}
		delete(want, a.PeerID)
	}
	sort.Slice(parsed.Assessments, func(i, j int) bool { return parsed.Assessments[i].PeerID < parsed.Assessments[j].PeerID })
	return parsed.Assessments, nil
}
