// Enterprise SSO Claim & OCR Confidence Policy Engine — C# / .NET 8 Reference Implementation (enterprise-sso-ocr-pipeline-kit)
using System.Text.RegularExpressions;

namespace EnterpriseSsoOcrKit;

public sealed record PolicyRule(string Id, string Token, int Weight, string Mask);
public sealed record PolicyEvaluation(string Decision, int RiskScore, IReadOnlyList<string> MatchedRules, string SanitizedText, bool BudgetExceeded);

public static class CoreEngine
{
    public const int BlockThreshold = 55;
    public const int FlagThreshold = 30;
    public const double DefaultBudgetCap = 500.0;

    public static readonly IReadOnlyList<PolicyRule> DefaultRules = new[]
    {
        new PolicyRule("expired_token", "exp=expired", 65, "[REJECT_EXPIRED_SSO]"),
        new PolicyRule("untrusted_issuer", "iss=unknown", 55, "[REJECT_ISSUER]"),
        new PolicyRule("low_ocr_confidence", "ocr_conf=low", 35, "[REVIEW_OCR]"),
        new PolicyRule("missing_mfa", "mfa=none", 30, "[FLAG_MFA]")
    };

    public static PolicyEvaluation EvaluatePolicy(string input, double spendUsd = 0.0, double budgetCapUsd = DefaultBudgetCap)
    {
        var lower = input.ToLowerInvariant();
        var risk = 0;
        var matched = new List<string>();
        var sanitized = input;

        foreach (var rule in DefaultRules)
        {
            if (lower.Contains(rule.Token.ToLowerInvariant(), StringComparison.Ordinal))
            {
                risk += rule.Weight;
                matched.Add(rule.Id);
                sanitized = Regex.Replace(sanitized, Regex.Escape(rule.Token), rule.Mask, RegexOptions.IgnoreCase);
            }
        }

        var budgetExceeded = spendUsd > budgetCapUsd;
        if (budgetExceeded)
        {
            risk += BlockThreshold;
            matched.Add("budget_cap_exceeded");
        }

        var decision = risk >= BlockThreshold ? "BLOCK" : risk >= FlagThreshold ? "FLAG" : "ALLOW";
        return new PolicyEvaluation(decision, risk, matched, sanitized, budgetExceeded);
    }
}
