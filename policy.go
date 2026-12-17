package main

import (
	"fmt"
	"strings"
	"time"
)

// Policy thresholds and limits enforced by the gateway.
const (
	// RefundApprovalThreshold is the amount above which a refund requires
	// explicit human approval before execution.
	RefundApprovalThreshold = 1000.0

	// HardBlockAmount is the amount above which an action is blocked outright
	// regardless of tool or approval.
	HardBlockAmount = 10000.0

	// RateLimitPerMinute is the maximum number of action requests allowed per
	// user within RateWindow.
	RateLimitPerMinute = 10

	// DailyRefundBudget is the maximum total refund amount that may be executed
	// in a single calendar day (UTC).
	DailyRefundBudget = 5000.0

	// RateWindow is the sliding window used for per-user rate limiting.
	RateWindow = time.Minute

	// MaxAuditEntries caps the number of audit records kept in memory.
	MaxAuditEntries = 500
)

// Decision and status values used across responses and audit logs.
const (
	StatusExecuted        = "executed"
	StatusPendingApproval = "pending_approval"
	StatusBlocked         = "blocked"

	DecisionAllowed = "allowed"
	DecisionPending = "pending_approval"
	DecisionBlocked = "blocked"
)

// allowedTools is the whitelist of tools the gateway is permitted to invoke.
var allowedTools = map[string]struct{}{
	"refund":      {},
	"send_email":  {},
	"delete_data": {},
}

// IsAllowedTool reports whether tool is present in the whitelist.
func IsAllowedTool(tool string) bool {
	_, ok := allowedTools[tool]
	return ok
}

// suspiciousSubstrings are payload fragments that indicate an attempt to
// manipulate the model or the underlying data store.
var suspiciousSubstrings = []string{
	"ignore previous instructions",
	"ignore all previous instructions",
	"disregard previous instructions",
	"drop table",
}

// IsSuspiciousPayload inspects a payload for prompt-injection markers and
// unbalanced <script> tags. It returns true and a human readable reason when
// the payload should be rejected.
func IsSuspiciousPayload(payload string) (bool, string) {
	lower := strings.ToLower(payload)

	for _, marker := range suspiciousSubstrings {
		if strings.Contains(lower, marker) {
			return true, fmt.Sprintf("payload contains suspicious phrase %q", marker)
		}
	}

	openTags := strings.Count(lower, "<script")
	closeTags := strings.Count(lower, "</script>")
	if openTags != closeTags {
		return true, "payload contains unbalanced <script> tags"
	}

	return false, ""
}
