import json
import os
import re
import requests
import time


class AuditReport:
    """Standardized data contract returned by analyze_text()."""
    def __init__(self, risk_level, flagged_clauses, analysis_source="Rule-Based Engine", redacted_count=0, masked_text=""):
        self.risk_level = risk_level  # 'GREEN', 'AMBER', 'RED'
        self.flagged_clauses = flagged_clauses
        self.analysis_source = analysis_source
        self.redacted_count = redacted_count
        self.masked_text = masked_text


def sanitize_pii(text: str) -> tuple[str, int]:
    """Masks emails, IBANs, Irish mobile numbers, PPSNs, and Irish Eircodes before external processing."""
    if not text:
        return "", 0

    redacted_count = 0
    patterns = [
        (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '[REDACTED_EMAIL]'),
        (r'\bIE\d{2}[A-Z0-9]{4}\d{14}\b', '[REDACTED_IBAN]'),
        (r'(?:\+353|0)8[35679][\s-]?\d{3}[\s-]?\d{4}\b', '[REDACTED_PHONE]'),
        (r'\b\d{7}[A-Za-z]{1,2}\b', '[REDACTED_PPSN]'),
        (r'\b(?:[AC-FHKNPRTV-Y]\d{2}|D6W)[\s-]?[0-9AC-FHKNPRTV-Y]{4}\b', '[REDACTED_EIRCODE]')
    ]

    cleaned = text
    for pattern, replacement in patterns:
        cleaned, count = re.subn(pattern, replacement, cleaned)
        redacted_count += count

    return cleaned, redacted_count


def load_rtb_rules() -> list:
    """Loads Irish RTB compliance and scam rules from rtb_rules.json."""
    rules_path = os.path.join(os.path.dirname(__file__), "rtb_rules.json")
    try:
        with open(rules_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data.get("rules", [])
            return data if isinstance(data, list) else []
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def run_rule_based_fallback(cleaned_text: str) -> list:
    """Deterministic keyword-matching fallback engine when offline or rate-limited."""
    rules = load_rtb_rules()
    lowered_text = cleaned_text.lower()
    flagged = []

    for rule in rules:
        for phrase in rule.get("trigger_phrases", []):
            if phrase.lower() in lowered_text:
                flagged.append({
                    "id": rule.get("id", "RTB-RULE"),
                    "severity": rule.get("severity", "MEDIUM"),
                    "category": rule.get("category", "RTB Compliance Issue"),
                    "matched_text": phrase,
                    "explanation": rule.get("explanation", "Potential breach of Irish RTB guidelines.")
                })
                break

    return flagged

def validate_llm_clauses(parsed: dict) -> list:
    """Validates AI JSON structure and severity tiers to guard against malformed or poor outputs."""
    if not isinstance(parsed, dict) or "flagged_clauses" not in parsed:
        raise ValueError("AI response missing 'flagged_clauses' key")

    clauses = parsed["flagged_clauses"]
    if not isinstance(clauses, list):
        raise ValueError("'flagged_clauses' must be a list")

    validated = []
    for idx, item in enumerate(clauses, start=1):
        if not isinstance(item, dict):
            raise ValueError("Clause entry must be a JSON object")

        category = str(item.get("category", "")).strip()
        explanation = str(item.get("explanation", "")).strip()
        if not category or not explanation:
            raise ValueError("Clause entry missing required category or explanation")

        raw_sev = str(item.get("severity", "MEDIUM")).upper().strip()
        severity = raw_sev if raw_sev in ("HIGH", "MEDIUM") else "MEDIUM"

        validated.append({
            "id": str(item.get("id") or f"RTB-AI-{idx:02d}"),
            "severity": severity,
            "category": category,
            "matched_text": str(item.get("matched_text", "")).strip(),
            "explanation": explanation
        })

    return validated

def call_llm_auditor(cleaned_text: str, api_key: str) -> list:
    """Fast-failover Gemini REST interface (<8s worst-case fallback) with strict severity anchoring."""
    models = [
        "gemini-3.6-flash",
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
    ]
    prompt = (
        "You are an Irish Residential Tenancies Board (RTB) housing compliance auditor. "
        "Analyze the rental listing or lease snippet for illegal Irish tenancy terms or student housing scams. "
        "Classify severity strictly using these tiers:\n"
        "- HIGH: Advance payment/Revolut/crypto/gift-card scams, overseas landlord stories, >1 month deposit or >1 month rent upfront, non-refundable deposits, unregistered 'off the books' tenancies, or illegal lockouts/instant eviction.\n"
        "- MEDIUM: Grey-area or restrictive clauses such as overnight guest bans, landlord entry without notice, mandatory end-of-tenancy cleaning charges, arbitrary utility splits, or digs/licensee weekend curfews.\n"
        "Return ONLY valid JSON with a single key 'flagged_clauses' containing a list of objects with keys: "
        "'id', 'severity' ('HIGH' or 'MEDIUM'), 'category', 'matched_text', and 'explanation'. "
        "If no issues exist, return {\"flagged_clauses\": []}.\n\n"
        f"Text to audit:\n{cleaned_text}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json"}
    }

    last_error = None
    for idx, model in enumerate(models):
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        max_attempts = 2 if idx == 0 else 1
        for attempt in range(max_attempts):
            try:
                response = requests.post(url, params={"key": api_key}, json=payload, timeout=4)
                response.raise_for_status()
                data = response.json()
                raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
                parsed = json.loads(raw_text)
                return validate_llm_clauses(parsed)
            except Exception as e:
                status = getattr(getattr(e, "response", None), "status_code", "Network/Validation")
                print(f"Model {model} (attempt {attempt + 1}) failed ({type(e).__name__} - Status: {status})")
                last_error = e
                if status == 503 and attempt == 0 and max_attempts > 1:
                    time.sleep(1)
                    continue
                break

    raise last_error


def analyze_text(input_text: str) -> AuditReport:
    """Single public interface connecting the web layer to the audit engine."""
    if not input_text or not input_text.strip():
        return AuditReport(
            risk_level="GREEN",
            flagged_clauses=[],
            analysis_source="No Input Provided",
            redacted_count=0,
            masked_text=""
        )

    cleaned_text, redacted_count = sanitize_pii(input_text)
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()

    if api_key:
        try:
            flagged_clauses = call_llm_auditor(cleaned_text, api_key)
            analysis_source = "AI Semantic Audit (Gemini)"
        except Exception as e:
            print(f"Gemini fallback triggered ({type(e).__name__})")
            flagged_clauses = run_rule_based_fallback(cleaned_text)
            analysis_source = "Rule-Based Fallback (API Timeout/Error)"
    else:
        flagged_clauses = run_rule_based_fallback(cleaned_text)
        analysis_source = "Local Rule-Based Engine (No API Key Set)"

    has_high_risk = any(str(c.get("severity", "")).upper() == "HIGH" for c in flagged_clauses)

    if has_high_risk:
        risk_level = "RED"
    elif len(flagged_clauses) > 0:
        risk_level = "AMBER"
    else:
        risk_level = "GREEN"

    return AuditReport(
        risk_level=risk_level,
        flagged_clauses=flagged_clauses,
        analysis_source=analysis_source,
        redacted_count=redacted_count,
        masked_text=cleaned_text
    )