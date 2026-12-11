package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/proto"
)

// Analyst is an OPTIONAL advisory assessment by a local LLM (Ollama). It is
// monitoring only: its output is never an input to any authorization, quorum,
// trust or revocation decision (§9.1, §21.1). When it is unavailable it says so.
type Analyst struct {
	URL, Model string
	client     *http.Client
	mu         sync.Mutex
	rep        AnalystReport
	last       time.Time
	evidence   string
}

type AnalystReport struct {
	Status      string   `json:"status"` // DISABLED | ANALYZING | READY | UNAVAILABLE
	Advisory    bool     `json:"advisory"`
	Model       string   `json:"model,omitempty"`
	Assessments []string `json:"assessments"`
	Error       string   `json:"error,omitempty"`
	GeneratedAt string   `json:"generated_at,omitempty"`
}

func NewAnalyst(url, model string) *Analyst {
	a := &Analyst{URL: strings.TrimRight(url, "/"), Model: model, client: &http.Client{Timeout: 60 * time.Second}}
	a.rep = AnalystReport{Status: "DISABLED", Advisory: true, Assessments: []string{}}
	if url != "" {
		a.rep.Status = "UNAVAILABLE"
		a.rep.Error = "no analysis yet"
	}
	return a
}

func (a *Analyst) Report() AnalystReport { a.mu.Lock(); defer a.mu.Unlock(); return a.rep }

// Maybe re-analyses at most every 30 s when the evidence changed.
func (a *Analyst) Maybe(ctx context.Context, c *Coordinator) {
	if a == nil || a.URL == "" {
		return
	}
	c.mu.Lock()
	var lines []string
	ev := c.st.Events
	if len(ev) > 40 {
		ev = ev[len(ev)-40:]
	}
	for _, e := range ev {
		lines = append(lines, fmt.Sprintf("%s %s %s simulated=%v %s", e.Time, e.Type, e.Actor, e.Simulated, string(e.Payload)))
	}
	c.mu.Unlock()
	evidence := strings.Join(lines, "\n")
	a.mu.Lock()
	if evidence == a.evidence || time.Since(a.last) < 30*time.Second {
		a.mu.Unlock()
		return
	}
	a.last, a.evidence = time.Now(), evidence
	a.rep.Status = "ANALYZING"
	a.mu.Unlock()
	go func() {
		out, err := a.ask(ctx, evidence)
		a.mu.Lock()
		defer a.mu.Unlock()
		if err != nil {
			a.rep = AnalystReport{Status: "UNAVAILABLE", Advisory: true, Model: a.Model, Assessments: []string{}, Error: err.Error()}
			return
		}
		a.rep = AnalystReport{Status: "READY", Advisory: true, Model: a.Model, Assessments: out, GeneratedAt: proto.FormatTime(time.Now())}
	}()
}

func (a *Analyst) ask(ctx context.Context, evidence string) ([]string, error) {
	prompt := "You are an advisory security analyst. Using ONLY these audit events, list up to 3 short observations. " +
		"Say which events are marked simulated. Respond as JSON {\"assessments\":[\"...\"]}.\n\n" + evidence
	body, _ := json.Marshal(map[string]any{"model": a.Model, "prompt": prompt, "stream": false, "format": "json"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.URL+"/api/generate", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("ollama returned %s", resp.Status)
	}
	var g struct {
		Response string `json:"response"`
	}
	if err := json.Unmarshal(data, &g); err != nil {
		return nil, err
	}
	var r struct {
		Assessments []string `json:"assessments"`
	}
	if err := json.Unmarshal([]byte(g.Response), &r); err != nil {
		return nil, fmt.Errorf("model output was not the requested JSON")
	}
	if len(r.Assessments) > 3 {
		r.Assessments = r.Assessments[:3]
	}
	return r.Assessments, nil
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
