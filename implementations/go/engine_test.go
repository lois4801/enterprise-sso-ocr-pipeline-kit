package ssoocr

import "testing"

func TestEvaluatePolicyAllow(t *testing.T) {
	res := EvaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=0.98", 0, DefaultBudgetCap, nil)
	if res.Decision != "ALLOW" || res.RiskScore != 0 {
		t.Fatalf("expected ALLOW with score 0, got %+v", res)
	}
}

func TestEvaluatePolicyFlag(t *testing.T) {
	res := EvaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=low", 0, DefaultBudgetCap, nil)
	if res.Decision != "FLAG" || len(res.MatchedRules) == 0 {
		t.Fatalf("expected FLAG with matches, got %+v", res)
	}
}

func TestEvaluatePolicyBlock(t *testing.T) {
	res := EvaluatePolicy("iss=unknown exp=expired role=guest ocr_conf=low", 0, DefaultBudgetCap, nil)
	if res.Decision != "BLOCK" || res.RiskScore < BlockThreshold {
		t.Fatalf("expected BLOCK, got %+v", res)
	}
}

func TestEvaluatePolicyBudgetKillSwitch(t *testing.T) {
	res := EvaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=0.98", DefaultBudgetCap+10, DefaultBudgetCap, nil)
	if res.Decision != "BLOCK" || !res.BudgetExceeded {
		t.Fatalf("expected budget kill-switch BLOCK, got %+v", res)
	}
}
