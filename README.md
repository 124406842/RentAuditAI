# RentAuditAI — Student Rental & Lease Checker (IS3329)

RentAuditAI is a small Flask web app built to help students in Cork spot rental scams and dodgy lease terms before handing over any money. You paste in a Daft listing, landlord email, or contract snippet, and it checks the text against Irish Residential Tenancies Board (RTB) rules.

## Project Layout

The codebase is split into separate files so the web layer, audit logic, and local rules stay decoupled:

- `app.py` — The Flask web server. It handles `/` and `/audit`, passes user input into `analyze_text()`, and keeps an in-memory history of the last 5 scans (nothing is saved to a database, and personal details are masked before hitting the history list).
- `auditor.py` — Where the actual checking happens. Every scan goes through `analyze_text()` and returns a standard `AuditReport`:
  1. **Privacy Guard (`sanitize_pii`):** Uses regex to strip out emails, Irish IBANs, Irish mobile numbers (`083`/`085`/`086`/`087`/`089` or `+353`), and PPSNs before anything leaves the server.
  2. **Gemini AI Audit (`call_llm_auditor`):** If `GEMINI_API_KEY` is set, it sends the masked text to the Gemini REST API (`v1beta`). It tries `gemini-3.6-flash` first, then steps down through `gemini-3.5-flash`, `gemini-3.5-flash-lite`, `gemini-3-flash-preview`, and `gemini-flash-lite-latest` (retrying once after 3 seconds if a model returns a `503` overload error).
  3. **Local Rule Fallback (`run_rule_based_fallback`):** If there is no API key set, the network drops, or all Gemini models time out, it automatically switches to local keyword matching so the app never crashes.
- `rtb_rules.json` — Local JSON file holding common Irish rental scam phrases and RTB rule triggers used by the fallback checker.
- `templates/index.html` & `templates/results.html` — Two-page HTML/Jinja2 interface for pasting text, displaying the legal disclaimer, and showing the Red/Amber/Green breakdown.
- `test_auditor.py` — 8 `pytest` unit and integration tests covering risk levels, PII redaction, API timeout fallback, mocked Gemini JSON responses, and the Flask routes.

## Setup & Installation

1. Open a terminal inside the `RentAuditAI` folder and set up a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\activate
   ```

2. Install the required packages:
   ```bash
   pip install -r requirements.txt
   ```

3. **(Optional) Add your Gemini API key:**
   You don't need an API key to run or test the app—without one, it uses the local `rtb_rules.json` engine automatically. If you want to run live AI scans, export your key first:
   ```bash
   export GEMINI_API_KEY="your-gemini-api-key"
   ```

## Running the App & Tests

Start the Flask server (runs on port `5001`):
```bash
python app.py
```
Open `http://127.0.0.1:5001` in your browser.

To run the automated test suite:
```bash
pytest -v
```

## Sample Text to Test Each Risk Level

If you want to quickly test `GREEN`, `AMBER`, and `RED` results (plus PII masking) in the browser, paste any of these snippets in:

**1. Green (Low Risk / Normal Listing)**
> Bright single room near UCC on College Road. €750/month paid by standard bank transfer after viewing the property in person and signing an official RTB lease agreement.

**2. Amber (Moderate Risk / Restrictive Clauses)**
>Double room available near Western Road, Cork. Standard €750 monthly rent paid by bank transfer after viewing in person. Please note there is a strict no-pets policy, utility bills are split at the landlord's discretion rather than by meter, and a €120 professional cleaning fee applies at the end of the tenancy.

**3. Red (High Risk Scam + Privacy Guard Test)**
> Urgent student room near UCC! I'm abroad for work so cash only — send deposit via Revolut before viewing and six months rent upfront with a non-refundable deposit. Contact landlord@corklets.ie or 087 123 4567 (IBAN: IE29AIBK93115212345678).

Running snippet 3 should give a `RED` verdict flagging the advance-payment scam and illegal deposit terms, while masking 3 personal items (`[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_IBAN]`) in the status bar and session history.
