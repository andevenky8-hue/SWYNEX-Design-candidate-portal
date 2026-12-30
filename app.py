import csv, json, io
from functools import wraps
from pathlib import Path
import pandas as pd
from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash
from config import SECRET_KEY, DATA_DIR, REQUIRED_FIELDS, VALID_STATUSES
from database import get_db, init_db
from validation import validate_records, can_transition, run_validation_cases

app = Flask(__name__)
app.secret_key = SECRET_KEY


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please sign in first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if session.get("account_type") not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def current_user():
    if not session.get("user_id"):
        return None
    with get_db() as db:
        return db.execute("SELECT * FROM users WHERE user_id=?", (session["user_id"],)).fetchone()


def seed_demo_users():
    demos = [
        ("Demo Candidate", "candidate@demo.local", "Candidate@123", "candidate"),
        ("Demo Recruiter", "recruiter@demo.local", "Recruiter@123", "recruiter"),
        ("Demo Viewer", "viewer@demo.local", "Viewer@123", "viewer"),
    ]
    with get_db() as db:
        for name, email, password, role in demos:
            exists = db.execute("SELECT user_id FROM users WHERE email=?", (email,)).fetchone()
            if not exists:
                db.execute("INSERT INTO users(name,email,password_hash,account_type) VALUES(?,?,?,?)",
                           (name, email, generate_password_hash(password), role))


def import_initial_csv():
    with get_db() as db:
        count = db.execute("SELECT COUNT(*) FROM applications").fetchone()[0]
        if count:
            return
        path = DATA_DIR / "practice-data.csv"
        if path.exists():
            records = pd.read_csv(path, dtype=str, keep_default_na=False).to_dict(orient="records")
            valid, errors = validate_records(records)
            for row in valid:
                db.execute("INSERT OR IGNORE INTO applications(application_id,role,status,submitted_date,reviewer_role) VALUES(?,?,?,?,?)",
                           tuple(row[f] for f in REQUIRED_FIELDS))


@app.context_processor
def inject_user():
    return {"logged_user": current_user(), "year": 2026}


@app.route("/")
def index():
    with get_db() as db:
        totals = db.execute("SELECT COUNT(*) FROM applications").fetchone()[0]
    return render_template("index.html", total=totals)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not name or not email or len(password) < 8 or password != confirm:
            flash("Enter all fields, use an 8-character password, and make both passwords match.", "danger")
        else:
            try:
                with get_db() as db:
                    db.execute("INSERT INTO users(name,email,password_hash,account_type) VALUES(?,?,?,'candidate')",
                               (name, email, generate_password_hash(password)))
                flash("Candidate account created. Please sign in.", "success")
                return redirect(url_for("login"))
            except Exception:
                flash("That email may already be registered.", "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["user_id"]
            session["account_type"] = user["account_type"]
            session["name"] = user["name"]
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have signed out.", "success")
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    role = session["account_type"]
    if role in ("recruiter", "viewer"):
        with get_db() as db:
            counts = {s: db.execute("SELECT COUNT(*) FROM applications WHERE status=?", (s,)).fetchone()[0] for s in VALID_STATUSES}
            total = sum(counts.values())
            applications = db.execute("SELECT * FROM applications ORDER BY application_id").fetchall()
        return render_template("recruiter_dashboard.html", counts=counts, total=total, applications=applications, readonly=role == "viewer")
    with get_db() as db:
        applications = db.execute("SELECT * FROM applications WHERE candidate_user_id=? ORDER BY rowid DESC", (session["user_id"],)).fetchall()
    return render_template("candidate_dashboard.html", applications=applications)


@app.route("/apply", methods=["GET", "POST"])
@login_required
@roles_required("candidate")
def apply():
    if request.method == "POST":
        job_role = request.form.get("job_role", "").strip()
        if not job_role:
            flash("Please enter the job role.", "danger")
        else:
            app_id = None
            with get_db() as db:
                user = db.execute("SELECT * FROM users WHERE user_id=?", (session["user_id"],)).fetchone()
                last = db.execute("SELECT COUNT(*) FROM applications").fetchone()[0] + 1
                app_id = f"CAND-{last:04d}"
                db.execute("INSERT INTO applications(application_id,role,status,submitted_date,reviewer_role,candidate_user_id,candidate_name,candidate_email) VALUES(?,?,?,?,?,?,?,?)",
                           (app_id, job_role, "pending", pd.Timestamp.now().strftime("%Y-%m-%d"), "recruiter", user["user_id"], user["name"], user["email"]))
                db.execute("INSERT INTO application_history(application_id,previous_status,new_status,changed_by) VALUES(?,?,?,?)", (app_id, None, "pending", user["email"]))
            flash(f"Application {app_id} submitted successfully.", "success")
            return redirect(url_for("dashboard"))
    return render_template("apply.html")


@app.route("/applications/<application_id>")
@login_required
def application_detail(application_id):
    with get_db() as db:
        record = db.execute("SELECT * FROM applications WHERE application_id=?", (application_id,)).fetchone()
        if not record:
            abort(404)
        if session["account_type"] == "candidate" and record["candidate_user_id"] != session["user_id"]:
            abort(403)
        history = db.execute("SELECT * FROM application_history WHERE application_id=? ORDER BY history_id DESC", (application_id,)).fetchall()
    return render_template("application_detail.html", record=record, history=history)


@app.route("/applications/<application_id>/status", methods=["POST"])
@login_required
@roles_required("recruiter")
def update_status(application_id):
    new_status = request.form.get("status", "").lower()
    with get_db() as db:
        record = db.execute("SELECT * FROM applications WHERE application_id=?", (application_id,)).fetchone()
        if not record:
            abort(404)
        old_status = record["status"]
        if new_status not in VALID_STATUSES or not can_transition(old_status, new_status):
            flash(f"Transition from {old_status} to {new_status} is not permitted.", "danger")
        else:
            db.execute("UPDATE applications SET status=? WHERE application_id=?", (new_status, application_id))
            db.execute("INSERT INTO application_history(application_id,previous_status,new_status,changed_by) VALUES(?,?,?,?)",
                       (application_id, old_status, new_status, session.get("name", "recruiter")))
            flash("Application status updated.", "success")
    return redirect(url_for("application_detail", application_id=application_id))


@app.route("/import", methods=["GET", "POST"])
@login_required
@roles_required("recruiter")
def import_data():
    if request.method == "POST":
        upload = request.files.get("file")
        if not upload or not upload.filename:
            flash("Choose a CSV or JSON file.", "danger")
            return redirect(url_for("import_data"))
        try:
            content = upload.read().decode("utf-8-sig")
            if upload.filename.lower().endswith(".csv"):
                records = pd.read_csv(io.StringIO(content), dtype=str, keep_default_na=False).to_dict(orient="records")
            elif upload.filename.lower().endswith(".json"):
                records = json.loads(content)
                if not isinstance(records, list):
                    raise ValueError("JSON must contain a list of application objects.")
            else:
                raise ValueError("Only CSV and JSON files are supported.")
            valid, errors = validate_records(records)
            inserted = 0
            with get_db() as db:
                for row in valid:
                    try:
                        db.execute("INSERT INTO applications(application_id,role,status,submitted_date,reviewer_role) VALUES(?,?,?,?,?)",
                                   tuple(row[f] for f in REQUIRED_FIELDS))
                        inserted += 1
                    except Exception:
                        errors.append(f"{row['application_id']}: duplicate ID or database constraint failure.")
            session["last_import"] = {"inserted": inserted, "errors": errors}
            flash(f"Import finished: {inserted} record(s) added, {len(errors)} issue(s).", "success" if not errors else "warning")
        except Exception as exc:
            session["last_import"] = {"inserted": 0, "errors": [str(exc)]}
            flash(f"Could not import file: {exc}", "danger")
        return redirect(url_for("import_data"))
    return render_template("import.html", result=session.pop("last_import", None))


@app.route("/export")
@login_required
@roles_required("recruiter", "viewer")
def export_data():
    with get_db() as db:
        rows = db.execute("SELECT application_id,role,status,submitted_date,reviewer_role FROM applications ORDER BY application_id").fetchall()
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=REQUIRED_FIELDS)
    writer.writeheader()
    for row in rows:
        writer.writerow(dict(row))
    return send_file(io.BytesIO(output.getvalue().encode("utf-8")), mimetype="text/csv", as_attachment=True, download_name="processed-data.csv")


@app.route("/validation")
@login_required
@roles_required("recruiter", "viewer")
def validation_page():
    results = run_validation_cases()
    return render_template("validation.html", results=results)


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="You do not have permission to access this page."), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="The requested page or application was not found."), 404


with app.app_context():
    init_db()
    seed_demo_users()
    import_initial_csv()

if __name__ == "__main__":
    app.run(debug=True)
