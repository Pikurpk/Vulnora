import json
import re
import secrets
import threading
import time
from collections import deque
from pathlib import Path

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, url_for

from . import assistant, verify
from .core import normalize_url
from .scanner import MODULES, compare, scan
from .tools import TOOLS

app = Flask(__name__)
app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
app.config.setdefault("REPORT_DIR", Path("reports"))
TOKEN = secrets.token_hex(16)
jobs = {}
chat_times = deque(maxlen=20)


@app.context_processor
def shared():
    return {"tools": TOOLS}


@app.after_request
def secure_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def report_path(scan_id):
    if not re.fullmatch(r"[0-9a-f]{12}", scan_id):
        abort(404)
    return Path(app.config["REPORT_DIR"]) / f"{scan_id}.json"


def load(scan_id):
    path = report_path(scan_id)
    if not path.is_file():
        abort(404)
    return json.loads(path.read_text(encoding="utf-8"))


def history(limit=10, folder=None):
    files = sorted(Path(folder or app.config["REPORT_DIR"]).glob("*.json"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    return [(p.stem, json.loads(p.read_text(encoding="utf-8"))) for p in files[:limit]]


def previous_report(report, folder):
    for _, old in history(limit=None, folder=folder):
        if (old["target"], old.get("modules")) == (report["target"], report["modules"]) and not old["errors"]:
            return old


def run_job(scan_id, path, target, modules, pages, delay):
    job = jobs[scan_id]
    try:
        report = scan(target, modules, max_pages=pages, delay=delay,
                      progress=lambda pct, step: job.update(percent=pct, step=step))
        path.parent.mkdir(parents=True, exist_ok=True)
        old = previous_report(report, path.parent)
        report["changes"] = compare(old, report) if old and not report["errors"] else None
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        job["state"] = "done"
    except Exception as exc:  # show the failure in the UI instead of losing the thread
        app.logger.exception("Scan failed")
        job.update(state="failed", step=f"Scan failed: {exc}")


@app.route("/", methods=["GET", "POST"])
def index():
    tool = request.args.get("tool")
    tool = tool if tool in TOOLS else None
    error, proof, selected = None, None, [tool] if tool else list(MODULES)
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("token", ""), TOKEN):
            abort(403)
        selected = [m for m in request.form.getlist("modules") if m in MODULES]
        target = request.form.get("target", "")
        if not request.form.get("authorized"):
            error = "Confirm that you are authorized to test this website."
        elif not selected:
            error = "Select at least one module."
        else:
            try:
                target = normalize_url(target)
                pages = min(max(int(request.form.get("pages", 20)), 1), 100)
                delay = min(max(float(request.form.get("delay", 0.2)), 0.1), 5.0)
            except ValueError as exc:
                error = str(exc)
            else:
                if not verify.is_verified(target):
                    proof = verify.instructions(target)
            if not error and not proof:
                scan_id = secrets.token_hex(6)
                jobs[scan_id] = {"state": "running", "percent": 0, "step": "Starting", "target": target}
                threading.Thread(target=run_job, daemon=True,
                                 args=(scan_id, report_path(scan_id), target, selected, pages, delay)).start()
                return redirect(url_for("progress", scan_id=scan_id))
    return render_template("index.html", modules=MODULES, selected=selected, error=error, proof=proof, tool=tool,
                           token=TOKEN, target=request.form.get("target", ""), history=history())


@app.route("/scan/<scan_id>")
def progress(scan_id):
    if scan_id not in jobs:
        abort(404)
    return render_template("progress.html", scan_id=scan_id, job=jobs[scan_id])


@app.route("/scan/<scan_id>/status")
def status(scan_id):
    if scan_id not in jobs:
        abort(404)
    return jsonify(jobs[scan_id])


@app.route("/report/<scan_id>")
def report(scan_id):
    return render_template("report.html", report=load(scan_id), scan_id=scan_id, css=None,
                           token=TOKEN, ai_on=bool(assistant.api_key()))


def check_chat_request():
    if not secrets.compare_digest(request.headers.get("X-Token", ""), TOKEN):
        abort(403)
    now = time.time()
    while chat_times and now - chat_times[0] > 60:
        chat_times.popleft()
    if len(chat_times) >= chat_times.maxlen:
        abort(429)
    chat_times.append(now)


@app.route("/report/<scan_id>/chat", methods=["POST"])
def chat(scan_id):
    check_chat_request()
    data = request.get_json(silent=True) or {}
    message = str(data.get("message", "")).strip()[:1000]
    history = [t for t in data.get("history", []) if isinstance(t, dict)] if isinstance(data.get("history"), list) else []
    if not message:
        abort(400)
    reply, source, note = assistant.ask(load(scan_id), history, message)
    return jsonify(reply=reply, source=source, note=note)


@app.route("/report/<scan_id>/summary", methods=["POST"])
def summary(scan_id):
    check_chat_request()
    report = load(scan_id)
    if report.get("ai_summary"):
        return jsonify(reply=report["ai_summary"], source="gemini", note="")
    reply, source, note = assistant.summarize(report)
    if source == "gemini":
        report["ai_summary"] = reply
        report_path(scan_id).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return jsonify(reply=reply, source=source, note=note)


@app.route("/report/<scan_id>.<fmt>")
def download(scan_id, fmt):
    data = load(scan_id)
    if fmt == "json":
        body, mime = json.dumps(data, indent=2), "application/json"
    elif fmt == "html":
        css = (Path(app.static_folder) / "style.css").read_text(encoding="utf-8")
        body, mime = render_template("report.html", report=data, scan_id=scan_id, css=css), "text/html"
    else:
        abort(404)
    return Response(body, mimetype=mime, headers={
        "Content-Disposition": f"attachment; filename=vulnora-{scan_id}.{fmt}"})
