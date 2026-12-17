"""
dashboard.py
-------------
Flask web dashboard that visualizes analysis_result.json (produced by
main.py): protocol distribution, bandwidth over time, top talkers, and
anomaly alerts. This is what you run for the live demo.

Usage:
    python main.py --synthetic --duration 60 --inject-port-scan --inject-syn-flood
    python dashboard.py
    # then open http://127.0.0.1:5000 in a browser

"""

import html
import json
import os
from flask import Flask, render_template, jsonify

app = Flask(__name__)

RESULT_FILE = "analysis_result.json"


def load_result():
    if not os.path.exists(RESULT_FILE):
        return None, None
    try:
        with open(RESULT_FILE, encoding="utf-8") as f:
            return json.load(f), None
    except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
        return None, f"Could not read {RESULT_FILE}: {exc}"


@app.route("/")
def index():
    result, error = load_result()
    if error:
        return (f"<h2>Could not read analysis result.</h2>"
                f"<p>{html.escape(error)}</p>"), 500
    if result is None:
        return ("<h2>No analysis found.</h2>"
                f"<p>Run <code>python main.py --synthetic --duration 60 "
                f"--inject-port-scan --inject-syn-flood</code> first, "
                f"then refresh this page.</p>")
    return render_template("dashboard.html", result=result)


@app.route("/api/data")
def api_data():
    """Lets the frontend re-fetch fresh data without a full page reload,
    e.g. if you re-run main.py while the dashboard is open."""
    result, error = load_result()
    if error:
        return jsonify({"error": error}), 500
    if result is None:
        return jsonify({"error": "no analysis found"}), 404
    return jsonify(result)


if __name__ == "__main__":
    print(f"Dashboard starting. Reading from {RESULT_FILE}")
    print("Open http://127.0.0.1:5000 in your browser")
    app.run(debug=False, host="127.0.0.1", port=5000)
