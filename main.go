package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"
)

// ActionRequest is the JSON body accepted by POST /v1/actions.
type ActionRequest struct {
	IdempotencyKey string  `json:"idempotency_key"`
	Tool           string  `json:"tool"`
	Amount         float64 `json:"amount"`
	User           string  `json:"user"`
	Payload        string  `json:"payload"`
}

// ActionResponse is returned for every action and approval request.
type ActionResponse struct {
	ActionID string  `json:"action_id,omitempty"`
	Status   string  `json:"status"`
	Decision string  `json:"decision"`
	Reason   string  `json:"reason,omitempty"`
	Tool     string  `json:"tool,omitempty"`
	Amount   float64 `json:"amount,omitempty"`
	User     string  `json:"user,omitempty"`
}

// AuditEntry is a structured record of a policy decision.
type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	ActionID  string    `json:"action_id"`
	Tool      string    `json:"tool"`
	Amount    float64   `json:"amount"`
	Decision  string    `json:"decision"`
	Reason    string    `json:"reason"`
	User      string    `json:"user,omitempty"`
}

// storedResult caches the response for an idempotency key so duplicates can be
// served without re-executing the action.
type storedResult struct {
	code int
	body ActionResponse
}

// pendingAction represents a high-risk action awaiting approval.
type pendingAction struct {
	ID      string
	Req     ActionRequest
	Created time.Time
}

// Gateway holds all mutable state guarded by mu.
type Gateway struct {
	mu sync.Mutex

	idempotency map[string]storedResult
	pending     map[string]*pendingAction
	audit       []AuditEntry
	nextID      int64

	// Per-user sliding-window rate limiter.
	rateHits map[string][]time.Time

	// Daily refund budget accounting.
	budgetDay  string
	budgetUsed float64

	now      func() time.Time
	logger   *log.Logger
	maxAudit int
}

// NewGateway creates a Gateway with default policy limits. out receives one
// JSON audit line per decision; pass io.Discard to disable output.
func NewGateway(out io.Writer) *Gateway {
	if out == nil {
		out = os.Stdout
	}
	return &Gateway{
		idempotency: make(map[string]storedResult),
		pending:     make(map[string]*pendingAction),
		rateHits:    make(map[string][]time.Time),
		now:         time.Now,
		logger:      log.New(out, "", 0),
		maxAudit:    MaxAuditEntries,
	}
}

// routes registers the HTTP endpoints.
func (g *Gateway) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/actions", g.handleActions)
	mux.HandleFunc("POST /approve/{id}", g.handleApprove)
	mux.HandleFunc("GET /healthz", g.handleHealth)
	mux.HandleFunc("GET /audit", g.handleAudit)
	return mux
}

// process handles idempotency, evaluation, caching, and auditing atomically.
func (g *Gateway) process(req ActionRequest) (int, ActionResponse) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if stored, ok := g.idempotency[req.IdempotencyKey]; ok {
		return stored.code, stored.body
	}

	code, resp := g.evaluateLocked(req)
	g.idempotency[req.IdempotencyKey] = storedResult{code: code, body: resp}
	g.recordAuditLocked(req, resp)
	return code, resp
}

// evaluateLocked applies the policy engine to a new request. Caller must hold
// g.mu.
func (g *Gateway) evaluateLocked(req ActionRequest) (int, ActionResponse) {
	resp := ActionResponse{
		ActionID: g.newActionIDLocked(),
		Tool:     req.Tool,
		Amount:   req.Amount,
		User:     req.User,
	}

	if g.rateLimitedLocked(req.User) {
		return blockedResponse(&resp, http.StatusTooManyRequests, "per-minute rate limit exceeded")
	}

	if !IsAllowedTool(req.Tool) {
		return blockedResponse(&resp, http.StatusForbidden, "tool not in allowlist")
	}

	if bad, reason := IsSuspiciousPayload(req.Payload); bad {
		return blockedResponse(&resp, http.StatusBadRequest, reason)
	}

	if req.Amount > HardBlockAmount {
		return blockedResponse(&resp, http.StatusForbidden, "amount exceeds hard block threshold")
	}

	if req.Tool == "refund" && !g.budgetAvailableLocked(req.Amount) {
		return blockedResponse(&resp, http.StatusForbidden, "daily refund budget exceeded")
	}

	if req.Tool == "refund" && req.Amount > RefundApprovalThreshold {
		g.pending[resp.ActionID] = &pendingAction{
			ID:      resp.ActionID,
			Req:     req,
			Created: g.now(),
		}
		resp.Status = StatusPendingApproval
		resp.Decision = DecisionPending
		resp.Reason = "high-value refund requires approval"
		return http.StatusAccepted, resp
	}

	if req.Tool == "refund" {
		g.consumeBudgetLocked(req.Amount)
	}
	resp.Status = StatusExecuted
	resp.Decision = DecisionAllowed
	resp.Reason = "executed"
	return http.StatusOK, resp
}

func blockedResponse(resp *ActionResponse, code int, reason string) (int, ActionResponse) {
	resp.Status = StatusBlocked
	resp.Decision = DecisionBlocked
	resp.Reason = reason
	return code, *resp
}

func (g *Gateway) handleActions(w http.ResponseWriter, r *http.Request) {
	var req ActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, ActionResponse{
			Status:   StatusBlocked,
			Decision: DecisionBlocked,
			Reason:   "invalid JSON body",
		})
		return
	}
	if req.IdempotencyKey == "" {
		writeJSON(w, http.StatusBadRequest, ActionResponse{
			Status:   StatusBlocked,
			Decision: DecisionBlocked,
			Reason:   "idempotency_key is required",
		})
		return
	}

	code, resp := g.process(req)
	writeJSON(w, code, resp)
}

func (g *Gateway) handleApprove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	g.mu.Lock()
	pa, ok := g.pending[id]
	if !ok {
		g.mu.Unlock()
		writeJSON(w, http.StatusNotFound, ActionResponse{
			Status:   StatusBlocked,
			Decision: DecisionBlocked,
			Reason:   "action not found",
		})
		return
	}

	if !g.budgetAvailableLocked(pa.Req.Amount) {
		delete(g.pending, id)
		resp := ActionResponse{
			ActionID: pa.ID,
			Status:   StatusBlocked,
			Decision: DecisionBlocked,
			Reason:   "daily refund budget exceeded",
			Tool:     pa.Req.Tool,
			Amount:   pa.Req.Amount,
			User:     pa.Req.User,
		}
		g.recordAuditLocked(pa.Req, resp)
		g.mu.Unlock()
		writeJSON(w, http.StatusForbidden, resp)
		return
	}

	delete(g.pending, id)
	g.consumeBudgetLocked(pa.Req.Amount)
	resp := ActionResponse{
		ActionID: pa.ID,
		Status:   StatusExecuted,
		Decision: DecisionAllowed,
		Reason:   "approved and executed",
		Tool:     pa.Req.Tool,
		Amount:   pa.Req.Amount,
		User:     pa.Req.User,
	}
	g.recordAuditLocked(pa.Req, resp)
	g.mu.Unlock()

	writeJSON(w, http.StatusOK, resp)
}

func (g *Gateway) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (g *Gateway) handleAudit(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	logs := make([]AuditEntry, len(g.audit))
	copy(logs, g.audit)
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, logs)
}

// newActionIDLocked returns a monotonically increasing action identifier.
// Caller must hold g.mu.
func (g *Gateway) newActionIDLocked() string {
	g.nextID++
	return fmt.Sprintf("act_%d", g.nextID)
}

// rateLimitedLocked records a request for user and reports whether the
// per-minute limit has been exceeded. Caller must hold g.mu.
func (g *Gateway) rateLimitedLocked(user string) bool {
	now := g.now()
	cutoff := now.Add(-RateWindow)

	hits := g.rateHits[user]
	pruned := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			pruned = append(pruned, ts)
		}
	}

	if len(pruned) >= RateLimitPerMinute {
		g.rateHits[user] = pruned
		return true
	}

	g.rateHits[user] = append(pruned, now)
	return false
}

// rollDayLocked resets the daily refund counter when the calendar day changes.
// Caller must hold g.mu.
func (g *Gateway) rollDayLocked() {
	day := g.now().Format("2006-01-02")
	if day != g.budgetDay {
		g.budgetDay = day
		g.budgetUsed = 0
	}
}

// budgetAvailableLocked reports whether amount fits within today's refund
// budget. Caller must hold g.mu.
func (g *Gateway) budgetAvailableLocked(amount float64) bool {
	g.rollDayLocked()
	return g.budgetUsed+amount <= DailyRefundBudget
}

// consumeBudgetLocked adds amount to today's refund spend. Caller must hold
// g.mu.
func (g *Gateway) consumeBudgetLocked(amount float64) {
	g.rollDayLocked()
	g.budgetUsed += amount
}

// recordAuditLocked appends a structured audit entry, trims the ring buffer,
// and writes the entry as a JSON line. Caller must hold g.mu.
func (g *Gateway) recordAuditLocked(req ActionRequest, resp ActionResponse) {
	entry := AuditEntry{
		Timestamp: g.now().UTC(),
		ActionID:  resp.ActionID,
		Tool:      req.Tool,
		Amount:    req.Amount,
		Decision:  resp.Decision,
		Reason:    resp.Reason,
		User:      req.User,
	}

	g.audit = append(g.audit, entry)
	if len(g.audit) > g.maxAudit {
		g.audit = g.audit[len(g.audit)-g.maxAudit:]
	}

	if g.logger != nil {
		if line, err := json.Marshal(entry); err == nil {
			g.logger.Println(string(line))
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	addr := ":8080"
	if port := os.Getenv("PORT"); port != "" {
		addr = ":" + port
	}

	g := NewGateway(os.Stdout)
	server := &http.Server{
		Addr:              addr,
		Handler:           g.routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("safe-action-gateway listening on %s", addr)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}
