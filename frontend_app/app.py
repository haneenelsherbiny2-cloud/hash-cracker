"""Flask interface. Jobs run in a small thread pool so requests stay responsive."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Lock
from uuid import uuid4

from flask import Flask, jsonify, redirect, render_template, request, url_for

from config import SECRET_KEY, WORDLIST_DIR
from services import ValidationError, parse_user_input, start_audit

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="hash-test")
jobs: dict[str, dict] = {}
jobs_lock = Lock()


def _run_job(job_id: str, config: dict) -> None:
    result = start_audit(config)
    with jobs_lock:
        jobs[job_id].update(status="complete", result=result, finished_at=datetime.now(timezone.utc).isoformat())


@app.get("/")
def index():
    WORDLIST_DIR.mkdir(parents=True, exist_ok=True)
    wordlists = sorted(path.name for path in WORDLIST_DIR.iterdir() if path.is_file())
    return render_template("index.html", wordlists=wordlists, error=None)


@app.post("/tests")
def create_test():
    raw = request.form.to_dict()
    try:
        config = parse_user_input(raw)
    except ValidationError as exc:
        WORDLIST_DIR.mkdir(parents=True, exist_ok=True)
        wordlists = sorted(path.name for path in WORDLIST_DIR.iterdir() if path.is_file())
        return render_template("index.html", wordlists=wordlists, error=str(exc), form=raw), 400
    job_id = uuid4().hex
    with jobs_lock:
        jobs[job_id] = {"status": "running", "algorithm": config["algorithm"], "attack_method": config["attack_method"],
                        "created_at": datetime.now(timezone.utc).isoformat(), "result": None}
    executor.submit(_run_job, job_id, config)
    return redirect(url_for("results", job_id=job_id), code=303)


@app.get("/results/<job_id>")
def results(job_id: str):
    with jobs_lock:
        job = jobs.get(job_id)
        if job is None:
            return render_template("error.html", message="That test was not found. Results are kept only while this app process is running."), 404
        snapshot = dict(job)
    return render_template("results.html", job=snapshot, job_id=job_id)


@app.get("/api/tests/<job_id>")
def job_status(job_id: str):
    with jobs_lock:
        job = jobs.get(job_id)
        if job is None:
            return jsonify({"error": "Test not found"}), 404
        return jsonify(job)


@app.get("/history")
def history():
    with jobs_lock:
        rows = [{"id": key, "status": value["result"]["status"] if value.get("result") else "Running",
                 "algorithm": value["algorithm"], "attack_method": value["attack_method"],
                 "attempts": value["result"].get("attempts", 0) if value.get("result") else 0,
                 "elapsed_time": value["result"].get("elapsed_time", 0) if value.get("result") else 0,
                 "created_at": value["created_at"]} for key, value in reversed(list(jobs.items()))]
    return render_template("history.html", rows=rows)


@app.get("/about")
def about():
    return render_template("about.html")


@app.errorhandler(500)
def internal_error(_error):
    return render_template("error.html", message="Something went wrong. Please check the application logs."), 500


def run() -> None:
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)


if __name__ == "__main__":
    run()
