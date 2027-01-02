// Package ssoocr provides the Go implementation of Enterprise SSO Claim & OCR Confidence Policy Engine.
package ssoocr

import "strings"

type PolicyRule struct {
	ID     string
	Token  string
	Weight int
	Mask   string
}

type PolicyEvaluation struct {
	Decision       string
	RiskScore      int
	MatchedRules   []string
	SanitizedText  string
	BudgetExceeded bool
}

const (
	BlockThreshold   = 55
	FlagThreshold    = 30
	DefaultBudgetCap = 500.0
)

var DefaultRules = []PolicyRule{
	{ID: "expired_token", Token: "exp=expired", Weight: 65, Mask: "[REJECT_EXPIRED_SSO]"},
	{ID: "untrusted_issuer", Token: "iss=unknown", Weight: 55, Mask: "[REJECT_ISSUER]"},
	{ID: "low_ocr_confidence", Token: "ocr_conf=low", Weight: 35, Mask: "[REVIEW_OCR]"},
	{ID: "missing_mfa", Token: "mfa=none", Weight: 30, Mask: "[FLAG_MFA]"},
}

func EvaluatePolicy(input string, spendUSD float64, budgetCapUSD float64, rules []PolicyRule) PolicyEvaluation {
	if len(rules) == 0 {
		rules = DefaultRules
	}
	lower := strings.ToLower(input)
	risk := 0
	matched := []string{}
	sanitized := input

	for _, r := range rules {
		if strings.Contains(lower, strings.ToLower(r.Token)) {
			risk += r.Weight
			matched = append(matched, r.ID)
			sanitized = replaceCaseInsensitive(sanitized, r.Token, r.Mask)
		}
	}

	budgetExceeded := spendUSD > budgetCapUSD
	if budgetExceeded {
		risk += BlockThreshold
		matched = append(matched, "budget_cap_exceeded")
	}

	decision := "ALLOW"
	if risk >= BlockThreshold {
		decision = "BLOCK"
	} else if risk >= FlagThreshold {
		decision = "FLAG"
	}

	return PolicyEvaluation{
		Decision:       decision,
		RiskScore:      risk,
		MatchedRules:   matched,
		SanitizedText:  sanitized,
		BudgetExceeded: budgetExceeded,
	}
}

func replaceCaseInsensitive(src, token, mask string) string {
	lowerSrc := strings.ToLower(src)
	lowerTok := strings.ToLower(token)
	idx := strings.Index(lowerSrc, lowerTok)
	if idx < 0 {
		return src
	}
	return src[:idx] + mask + replaceCaseInsensitive(src[idx+len(token):], token, mask)
}
