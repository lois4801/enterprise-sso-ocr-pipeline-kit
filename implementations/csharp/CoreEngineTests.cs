using Xunit;

namespace EnterpriseSsoOcrKit;

public sealed class CoreEngineTests
{
    [Fact]
    public void AllowsCleanPayload()
    {
        var res = CoreEngine.EvaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=0.98");
        Assert.Equal("ALLOW", res.Decision);
        Assert.Equal(0, res.RiskScore);
    }

    [Fact]
    public void FlagsMediumRiskPayload()
    {
        var res = CoreEngine.EvaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=low");
        Assert.Equal("FLAG", res.Decision);
        Assert.NotEmpty(res.MatchedRules);
    }

    [Fact]
    public void BlocksHighRiskPayload()
    {
        var res = CoreEngine.EvaluatePolicy("iss=unknown exp=expired role=guest ocr_conf=low");
        Assert.Equal("BLOCK", res.Decision);
        Assert.True(res.RiskScore >= CoreEngine.BlockThreshold);
    }

    [Fact]
    public void BlocksWhenBudgetExceeded()
    {
        var res = CoreEngine.EvaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=0.98", CoreEngine.DefaultBudgetCap + 10.0);
        Assert.Equal("BLOCK", res.Decision);
        Assert.True(res.BudgetExceeded);
    }
}
