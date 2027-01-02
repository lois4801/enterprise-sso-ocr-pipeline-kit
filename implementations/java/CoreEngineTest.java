public final class CoreEngineTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        var clean = CoreEngine.evaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=0.98", 0.0, CoreEngine.DEFAULT_BUDGET_CAP);
        check("ALLOW".equals(clean.decision()) && clean.riskScore() == 0, "clean payload must ALLOW");

        var flagged = CoreEngine.evaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=low", 0.0, CoreEngine.DEFAULT_BUDGET_CAP);
        check("FLAG".equals(flagged.decision()) && !flagged.matchedRules().isEmpty(), "flagged payload must FLAG");

        var blocked = CoreEngine.evaluatePolicy("iss=unknown exp=expired role=guest ocr_conf=low", 0.0, CoreEngine.DEFAULT_BUDGET_CAP);
        check("BLOCK".equals(blocked.decision()) && blocked.riskScore() >= CoreEngine.BLOCK_THRESHOLD, "blocked payload must BLOCK");

        var over = CoreEngine.evaluatePolicy("iss=idp.enterprise.example role=analyst mfa=webauthn ocr_conf=0.98", CoreEngine.DEFAULT_BUDGET_CAP + 10.0, CoreEngine.DEFAULT_BUDGET_CAP);
        check("BLOCK".equals(over.decision()) && over.budgetExceeded(), "budget cap must BLOCK");
        System.out.println("Java CoreEngineTest passed (4/4)");
    }
}
