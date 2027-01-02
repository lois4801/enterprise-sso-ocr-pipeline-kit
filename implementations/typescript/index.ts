// Enterprise SSO Claim & OCR Confidence Policy Engine — TypeScript Reference Implementation (enterprise-sso-ocr-pipeline-kit)

export interface PolicyRule {
  id: string;
  token: string;
  weight: number;
  mask: string;
}

export interface PolicyEvaluation {
  decision: "ALLOW" | "FLAG" | "BLOCK";
  riskScore: number;
  matchedRules: string[];
  sanitizedText: string;
  budgetExceeded: boolean;
}

export const DEFAULT_RULES: readonly PolicyRule[] = [
  {
    "id": "expired_token",
    "token": "exp=expired",
    "weight": 65,
    "mask": "[REJECT_EXPIRED_SSO]"
  },
  {
    "id": "untrusted_issuer",
    "token": "iss=unknown",
    "weight": 55,
    "mask": "[REJECT_ISSUER]"
  },
  {
    "id": "low_ocr_confidence",
    "token": "ocr_conf=low",
    "weight": 35,
    "mask": "[REVIEW_OCR]"
  },
  {
    "id": "missing_mfa",
    "token": "mfa=none",
    "weight": 30,
    "mask": "[FLAG_MFA]"
  }
];

export const BLOCK_THRESHOLD = 55;
export const FLAG_THRESHOLD = 30;
export const DEFAULT_BUDGET_CAP = 500.0;

export function evaluatePolicy(
  input: string,
  spendUsd = 0,
  budgetCapUsd = DEFAULT_BUDGET_CAP,
  rules: readonly PolicyRule[] = DEFAULT_RULES,
): PolicyEvaluation {
  const lower = input.toLowerCase();
  let riskScore = 0;
  const matchedRules: string[] = [];
  let sanitizedText = input;

  for (const rule of rules) {
    if (lower.includes(rule.token.toLowerCase())) {
      riskScore += rule.weight;
      matchedRules.push(rule.id);
      sanitizedText = sanitizedText.split(rule.token).join(rule.mask);
      if (sanitizedText === input) {
        const idx = sanitizedText.toLowerCase().indexOf(rule.token.toLowerCase());
        if (idx >= 0) sanitizedText = sanitizedText.slice(0, idx) + rule.mask + sanitizedText.slice(idx + rule.token.length);
      }
    }
  }

  const budgetExceeded = spendUsd > budgetCapUsd;
  if (budgetExceeded) {
    riskScore += BLOCK_THRESHOLD;
    matchedRules.push("budget_cap_exceeded");
  }

  const decision: "ALLOW" | "FLAG" | "BLOCK" =
    riskScore >= BLOCK_THRESHOLD ? "BLOCK" : riskScore >= FLAG_THRESHOLD ? "FLAG" : "ALLOW";

  return { decision, riskScore, matchedRules, sanitizedText, budgetExceeded };
}
