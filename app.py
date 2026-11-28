from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for
from auditor import analyze_text

app = Flask(__name__)
audit_history = []


@app.route('/', methods=['GET'])
def index():
    return render_template('index.html', history=audit_history)


@app.route('/audit', methods=['GET', 'POST'])
def audit_lease():
    if request.method == 'GET':
        return redirect(url_for('index'))

    lease_text = request.form.get('lease_text', '')
    report = analyze_text(lease_text)

    if lease_text.strip():
        single_line = ' '.join(report.masked_text.split())
        preview = single_line[:65] + ('...' if len(single_line) > 65 else '')

        audit_history.insert(0, {
            'time': datetime.now().strftime('%H:%M'),
            'risk_level': report.risk_level,
            'flag_count': len(report.flagged_clauses),
            'engine': 'Gemini AI' if 'AI' in report.analysis_source else 'Fallback',
            'preview': preview
        })
        del audit_history[5:]

    return render_template('results.html', result=report, lease_text=lease_text, history=audit_history)


if __name__ == '__main__':
    app.run(debug=True, port=5001)