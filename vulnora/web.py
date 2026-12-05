import json
import secrets

from flask import Flask, Response, abort, render_template, request

from .scanner import MODULES, scan

app = Flask(__name__)
app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
TOKEN = secrets.token_hex(16)
last_report = {}


@app.after_request
def secure_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/", methods=["GET", "POST"])
def index():
    report, error = None, None
    selected = list(MODULES)
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("token", ""), TOKEN):
            abort(403)
        selected = [m for m in request.form.getlist("modules") if m in MODULES]
        if not request.form.get("authorized"):
            error = "Confirm that you are authorized to test this website."
        elif not selected:
            error = "Select at least one module."
        else:
            try:
                pages = min(max(int(request.form.get("pages", 20)), 1), 100)
                report = scan(request.form.get("target", ""), selected, max_pages=pages)
                last_report["data"] = report
            except ValueError as exc:
                error = str(exc)
    return render_template("index.html", modules=MODULES, selected=selected, report=report,
                           error=error, token=TOKEN, target=request.form.get("target", ""))


@app.route("/report.json")
def download():
    if "data" not in last_report:
        abort(404)
    return Response(json.dumps(last_report["data"], indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=vulnora-report.json"})
