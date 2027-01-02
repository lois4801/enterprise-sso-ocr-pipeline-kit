import test from "node:test";
import assert from "node:assert/strict";
import { evaluatePolicy, DEFAULT_BUDGET_CAP } from "./index.ts";

test("allows clean compliant payload", () => {
  const res = evaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=0.98", 0);
  assert.equal(res.decision, "ALLOW");
  assert.equal(res.riskScore, 0);
  assert.equal(res.matchedRules.length, 0);
});

test("flags medium-risk payload and masks finding", () => {
  const res = evaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=low", 0);
  assert.equal(res.decision, "FLAG");
  assert.ok(res.matchedRules.length >= 1);
  assert.notEqual(res.sanitizedText, "iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=low");
});

test("blocks high-risk payload with multiple violations", () => {
  const res = evaluatePolicy("iss=unknown exp=expired role=guest ocr_conf=low", 0);
  assert.equal(res.decision, "BLOCK");
  assert.ok(res.riskScore >= 55);
  assert.ok(res.matchedRules.length >= 1);
});

test("blocks when FinOps budget cap is exceeded", () => {
  const res = evaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=0.98", DEFAULT_BUDGET_CAP + 10);
  assert.equal(res.decision, "BLOCK");
  assert.equal(res.budgetExceeded, true);
  assert.ok(res.matchedRules.includes("budget_cap_exceeded"));
});
