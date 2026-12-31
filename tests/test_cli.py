import json

from sso_ocr_kit.cli import main


def test_cli_verify_sso_json(capsys) -> None:
    rc = main(["verify-sso", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["saml"]["valid"] is True
    assert payload["oidc"]["valid"] is True
    assert payload["obo_least_privilege_approved"]["approved"] is True
    assert payload["obo_escalation_blocked"]["approved"] is False


def test_cli_ingest_demo_json(capsys) -> None:
    rc = main(["ingest-demo", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    rep = payload["ingestion_report"]
    assert rep["pre_ai_redaction_enforced"] is True
    assert rep["total_redactions"] == 4
