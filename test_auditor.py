import requests
from auditor import analyze_text, sanitize_pii, load_rtb_rules
from app import app, audit_history


def test_green_compliant_listing(monkeypatch):
    """Tests that a standard, compliant rental listing returns GREEN."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    report = analyze_text("Bright single room near UCC. Monthly rent paid via bank transfer after viewing and signing RTB lease.")
    assert report.risk_level == "GREEN"
    assert len(report.flagged_clauses) == 0


def test_amber_ambiguous_clause(monkeypatch):
    """Tests that a moderate-risk clause triggers AMBER."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    report = analyze_text("Strictly no overnight visitors allowed in the apartment.")
    assert report.risk_level == "AMBER"
    assert len(report.flagged_clauses) == 1


def test_red_scam_listing(monkeypatch):
    """Tests that a high-risk scam phrase from rtb_rules.json triggers RED."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    rules = load_rtb_rules()
    assert len(rules) > 0
    high_rule = next((r for r in rules if r.get("severity") == "HIGH"), rules[0])
    sample_phrase = high_rule["trigger_phrases"][0]

    report = analyze_text(f"Urgent room available: {sample_phrase} today.")
    expected_level = "RED" if high_rule.get("severity", "MEDIUM") == "HIGH" else "AMBER"
    assert report.risk_level == expected_level
    assert len(report.flagged_clauses) >= 1


def test_fallback_when_api_fails(monkeypatch):
    """Tests graceful fallback to local rules when the Gemini API times out or errors."""
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-for-timeout-test")

    def mock_timeout(*args, **kwargs):
        raise requests.Timeout("Simulated API timeout")

    monkeypatch.setattr("auditor.requests.post", mock_timeout)

    report = analyze_text("Standard room listing near Cork city centre.")
    assert "Fallback" in report.analysis_source
    assert report.risk_level == "GREEN"


def test_privacy_guard_masks_pii():
    """Component 1: Verifies Privacy Guard masks emails, IBANs, Irish phones, PPSNs, and Eircodes."""
    raw = "Email landlord@corklets.ie or call 087 123 4567. Address: T12 XY45. IBAN: IE29AIBK93115212345678, PPSN: 1234567A"
    cleaned, count = sanitize_pii(raw)

    assert count == 5
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_IBAN]" in cleaned
    assert "[REDACTED_PHONE]" in cleaned
    assert "[REDACTED_PPSN]" in cleaned
    assert "[REDACTED_EIRCODE]" in cleaned
    assert "landlord@corklets.ie" not in cleaned
    assert "T12 XY45" not in cleaned


def test_eircode_redaction_variations():
    """Verifies Privacy Guard catches Irish Eircodes with or without spaces."""
    raw = "Viewing at College Road T12AB99 or city centre D02 AF30."
    cleaned, count = sanitize_pii(raw)

    assert count == 2
    assert cleaned.count("[REDACTED_EIRCODE]") == 2
    assert "T12AB99" not in cleaned
    assert "D02 AF30" not in cleaned


def test_mocked_ai_component_integration(monkeypatch):
    """Component 2: Verifies the AI interface parses structured JSON flags when mocked."""
    monkeypatch.setenv("GEMINI_API_KEY", "fake-test-key")

    class DummyResponse:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "candidates": [{
                    "content": {
                        "parts": [{
                            "text": '{"flagged_clauses": [{"id": "RTB-AI-01", "severity": "HIGH", "category": "Advance Wire Scam", "matched_text": "Send deposit via Revolut", "explanation": "Never pay before viewing."}]}'
                        }]
                    }
                }]
            }

    monkeypatch.setattr("auditor.requests.post", lambda *args, **kwargs: DummyResponse())

    report = analyze_text("Send deposit via Revolut before viewing.")
    assert report.risk_level == "RED"
    assert report.analysis_source == "AI Semantic Audit (Gemini)"
    assert len(report.flagged_clauses) == 1


def test_malformed_ai_json_triggers_fallback(monkeypatch):
    """D3 Resilience: Verifies garbled JSON from Gemini falls back safely to local RTB rules."""
    monkeypatch.setenv("GEMINI_API_KEY", "fake-test-key")

    class GarbledResponse:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "candidates": [{
                    "content": {
                        "parts": [{
                            "text": "Sorry, I cannot process that request as valid JSON right now."
                        }]
                    }
                }]
            }

    monkeypatch.setattr("auditor.requests.post", lambda *args, **kwargs: GarbledResponse())

    report = analyze_text("Urgent room: cash only and send deposit via Revolut before viewing.")
    assert "Fallback" in report.analysis_source
    assert report.risk_level == "RED"
    assert len(report.flagged_clauses) >= 1


def test_invalid_ai_schema_triggers_fallback(monkeypatch):
    """D3 Resilience: Verifies AI JSON missing required fields triggers fallback rather than crashing."""
    monkeypatch.setenv("GEMINI_API_KEY", "fake-test-key")

    class BadSchemaResponse:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "candidates": [{
                    "content": {
                        "parts": [{
                            "text": '{"wrong_key": [{"foo": "bar"}]}'
                        }]
                    }
                }]
            }

    monkeypatch.setattr("auditor.requests.post", lambda *args, **kwargs: BadSchemaResponse())

    report = analyze_text("Strictly no overnight visitors allowed.")
    assert "Fallback" in report.analysis_source
    assert report.risk_level == "AMBER"


def test_fast_failover_cascade_caps_attempts(monkeypatch):
    """D3 Latency Fix: Verifies fast-failover makes at most 4 HTTP attempts across 3 models."""
    monkeypatch.setenv("GEMINI_API_KEY", "fake-test-key")
    monkeypatch.setattr("auditor.time.sleep", lambda _: None)

    call_count = 0

    def mock_503(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        err = requests.HTTPError("503 Service Unavailable")
        err.response = type("Resp", (), {"status_code": 503})()
        raise err

    monkeypatch.setattr("auditor.requests.post", mock_503)

    report = analyze_text("Clean room near UCC.")
    assert call_count == 4
    assert "Fallback" in report.analysis_source


def test_web_controller_index_route():
    """Component 3: Verifies Flask GET / renders the input screen and synthetic preset buttons."""
    client = app.test_client()
    response = client.get("/")

    assert response.status_code == 200
    assert b"RentAudit AI" in response.data
    assert b"Try Synthetic Sample" in response.data


def test_web_controller_audit_route_and_masked_history(monkeypatch):
    """Component 4: Verifies POST /audit renders results.html, masks PII in history, and GET /audit redirects."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    audit_history.clear()

    client = app.test_client()
    response = client.post("/audit", data={
        "lease_text": "Standard lease near UCC (T12 XY45). Contact testuser@ucc.ie for viewing."
    })

    assert response.status_code == 200
    assert b"Audit Results" in response.data
    assert len(audit_history) == 1
    assert "[REDACTED_EMAIL]" in audit_history[0]["preview"]
    assert "[REDACTED_EIRCODE]" in audit_history[0]["preview"]
    assert "testuser@ucc.ie" not in audit_history[0]["preview"]
    assert "T12 XY45" not in audit_history[0]["preview"]
    assert client.get("/audit").status_code == 302