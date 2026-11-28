# RentAuditAI — Student Rental & Lease Checker (IS3329)

RentAuditAI is a Flask web application that helps students in Cork check rental listings, emails, and lease agreements for scams or unfair terms under Irish Residential Tenancies Board (RTB) rules.

## How the Project Is Organised

Each file in the project handles one clear part of the system:

* **`templates/index.html` & `templates/results.html` — Web Interface (Front End):** A two-page flow where users paste a listing or lease snippet on `index.html`, read the legal disclaimer, and view their Red/Amber/Green safety verdict, flagged clause breakdown, and recent privacy-masked session scans on `results.html`.
* **`app.py` — Web Server & Routes:** Connects the webpage to the audit engine via the single `analyze_text()` interface. It handles `GET /` and `GET`/`POST /audit` requests and keeps an ephemeral in-memory list of the last 5 privacy-masked scans (nothing is persisted to a database).
* **`auditor.py` — Core Audit Engine:** Exposes `AuditReport` and `analyze_text()`, running a three-step safety pipeline:
  1. **Privacy Guard (`sanitize_pii`):** Masks emails (`[REDACTED_EMAIL]`), Irish IBANs (`[REDACTED_IBAN]`), Irish mobile numbers (`[REDACTED_PHONE]`), and PPSNs (`[REDACTED_PPSN]`) before any text is sent externally or stored in session history.
  2. **AI Semantic Audit (`call_llm_auditor`):** When `GEMINI_API_KEY` is set, sends the masked text to the Google Gemini REST API (`v1beta`) using a 5-model failover cascade:
     `gemini-3.6-flash` -> `gemini-3.5-flash` -> `gemini-3.5-flash-lite` -> `gemini-3-flash-preview` -> `gemini-flash-lite-latest`.
     Each model retries once after a 3-second delay (`time.sleep(3)`) on HTTP `503` before advancing to the next model.
  3. **Backup Rule Checker (`run_rule_based_fallback`):** Automatically falls back to deterministic local keyword matching against `rtb_rules.json` if `GEMINI_API_KEY` is not set, all Gemini models fail, or the request times out/errors.
* **`rtb_rules.json` — RTB Rules & Scam Knowledge Base:** Local JSON ruleset of Irish RTB compliance issues and student housing scam trigger phrases used by the rule-based engine and fallback.
* **`test_auditor.py` — Automated Tests:** An 8-test `pytest` suite covering Green/Amber/Red risk classification, API timeout fallback, PII redaction, mocked Gemini JSON integration, and Flask `/` and `/audit` routes.

---

## Setup & Installation

1. **Open a terminal in the `RentAuditAI` directory and create a virtual environment:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # On Windows: .venv\Scripts\activate
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **(Optional) Configure your Gemini API key:**
   Without `GEMINI_API_KEY`, RentAuditAI automatically runs using the local `rtb_rules.json` engine. To enable the Gemini AI semantic audit, export your API key:
   ```bash
   export GEMINI_API_KEY="your-gemini-api-key"
   ```

---

## Running the Application

Start the Flask development server (listens on port `5001`):
```bash
python app.py
```
Then open `http://127.0.0.1:5001` in your browser.

---

## Running Automated Tests

Run the full `pytest` suite with verbose output:
```bash
pytest -v
```
