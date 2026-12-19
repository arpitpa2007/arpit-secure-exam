import hmac
import json
import os
import random
import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config
from database import get_db_connection, init_db, utc_now_iso


app = Flask(__name__)
app.config.from_object(Config)
if os.environ.get("RENDER") or os.environ.get("FLASK_TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Ensure database schema and seed data exist whenever the app starts
init_db()

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VALID_OPTIONS = {"A", "B", "C", "D"}


# ---------------------------------------------------------------------------
# Database lifecycle helpers
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = get_db_connection()
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# ---------------------------------------------------------------------------
# CSRF & Security helpers
# ---------------------------------------------------------------------------
def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def validate_csrf():
    session_token = session.get("csrf_token", "")
    request_token = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or ""
    )
    if not session_token or not request_token:
        return False
    return hmac.compare_digest(session_token, request_token)


@app.before_request
def protect_from_csrf():
    """Validate CSRF token on every state-changing POST request."""
    if request.method == "POST":
        if not validate_csrf():
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Invalid or missing CSRF token."}), 403
            flash("Security check failed (invalid form token). Please try again.", "danger")
            abort(403)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Prevent sensitive exam or authenticated pages from being cached by browsers
    if request.endpoint in {
        "take_exam",
        "exam_instructions",
        "view_result",
        "student_dashboard",
        "admin_dashboard",
    }:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


@app.context_processor
def inject_globals():
    return {
        "csrf_token": get_csrf_token,
        "current_year": datetime.now(timezone.utc).year,
        "current_user": {
            "id": session.get("user_id"),
            "name": session.get("user_name"),
            "email": session.get("user_email"),
            "role": session.get("role"),
        }
        if session.get("user_id")
        else None,
    }


@app.template_filter("format_dt")
def format_dt(value):
    """Convert ISO UTC timestamp into readable string for UI."""
    if not value:
        return "—"
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone().strftime("%d %b %Y, %I:%M %p")
    except ValueError:
        return value


# ---------------------------------------------------------------------------
# Role-based access control decorators
# ---------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("student_login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Admin authentication is required.", "warning")
            return redirect(url_for("admin_login"))
        if session.get("role") != "admin":
            flash("Access denied. Students cannot access admin pages.", "danger")
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def student_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in as a student to access this page.", "warning")
            return redirect(url_for("student_login"))
        if session.get("role") != "student":
            flash("This page is restricted to student accounts.", "warning")
            return redirect(url_for("admin_dashboard"))
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Exam timer & evaluation helpers
# ---------------------------------------------------------------------------
def parse_utc(iso_str):
    dt = datetime.fromisoformat(iso_str)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def get_remaining_seconds(attempt_row, exam_row):
    """Calculate exact remaining exam seconds on the server using UTC clock."""
    start_dt = parse_utc(attempt_row["start_time"])
    deadline_dt = start_dt + timedelta(minutes=int(exam_row["duration"]))
    now_dt = datetime.now(timezone.utc)
    remaining = int((deadline_dt - now_dt).total_seconds())
    return max(0, remaining), deadline_dt


def finalize_attempt(db, attempt_id, final_status="submitted", end_time_iso=None):
    """
    Evaluate student answers strictly on the server and finalize the attempt.
    Uses conditional UPDATE so duplicate submissions are impossible.
    Returns True if finalized by this call, False if already finalized.
    """
    attempt = db.execute(
        "SELECT id, exam_id, status FROM exam_attempts WHERE id = ?",
        (attempt_id,),
    ).fetchone()
    if not attempt or attempt["status"] != "in_progress":
        return False

    questions = db.execute(
        "SELECT id, correct_answer, marks FROM questions WHERE exam_id = ?",
        (attempt["exam_id"],),
    ).fetchall()

    answers = db.execute(
        "SELECT question_id, selected_answer FROM student_answers WHERE attempt_id = ?",
        (attempt_id,),
    ).fetchall()
    answer_map = {row["question_id"]: row["selected_answer"] for row in answers}

    score = 0
    for q in questions:
        selected = answer_map.get(q["id"])
        if selected and selected == q["correct_answer"]:
            score += q["marks"]

    if end_time_iso is None:
        end_time_iso = utc_now_iso()

    cursor = db.execute(
        """
        UPDATE exam_attempts
        SET score = ?, status = ?, end_time = ?
        WHERE id = ? AND status = 'in_progress'
        """,
        (score, final_status, end_time_iso, attempt_id),
    )
    db.commit()
    return cursor.rowcount == 1


def auto_finalize_if_expired(db, attempt_row, exam_row):
    """Check server-side deadline and finalize if expired."""
    if attempt_row["status"] != "in_progress":
        return True, 0, None
    remaining, deadline_dt = get_remaining_seconds(attempt_row, exam_row)
    if remaining <= 0:
        finalize_attempt(
            db,
            attempt_row["id"],
            final_status="expired",
            end_time_iso=deadline_dt.replace(microsecond=0).isoformat(),
        )
        return True, 0, deadline_dt
    return False, remaining, deadline_dt


def calculate_attempt_breakdown(db, attempt_id):
    """Compute detailed, real-time result statistics from the database."""
    attempt = db.execute(
        """
        SELECT ea.*, e.title AS exam_title, e.description AS exam_description,
               e.duration, e.total_marks AS configured_total_marks,
               e.pass_percentage, u.name AS student_name, u.email AS student_email
        FROM exam_attempts ea
        JOIN exams e ON e.id = ea.exam_id
        JOIN users u ON u.id = ea.student_id
        WHERE ea.id = ?
        """,
        (attempt_id,),
    ).fetchone()
    if not attempt:
        return None

    questions = db.execute(
        "SELECT id, marks, correct_answer FROM questions WHERE exam_id = ?",
        (attempt["exam_id"],),
    ).fetchall()
    answers = db.execute(
        "SELECT question_id, selected_answer FROM student_answers WHERE attempt_id = ?",
        (attempt_id,),
    ).fetchall()
    answer_map = {a["question_id"]: a["selected_answer"] for a in answers}

    total_questions = len(questions)
    attempted = 0
    correct = 0
    incorrect = 0
    total_marks = 0
    obtained_marks = 0

    for q in questions:
        total_marks += q["marks"]
        selected = answer_map.get(q["id"])
        if selected in VALID_OPTIONS:
            attempted += 1
            if selected == q["correct_answer"]:
                correct += 1
                obtained_marks += q["marks"]
            else:
                incorrect += 1

    unanswered = total_questions - attempted
    # If exam has no questions left (edge case), avoid division by zero
    if total_marks == 0:
        total_marks = attempt["configured_total_marks"] or 0
        percentage = 0.0
    else:
        percentage = round((obtained_marks / total_marks) * 100, 2)

    pass_pct = float(attempt["pass_percentage"])
    passed = percentage >= pass_pct

    # Use stored score if exam still matches, otherwise real computed marks
    return {
        "attempt": attempt,
        "total_questions": total_questions,
        "attempted": attempted,
        "correct": correct,
        "incorrect": incorrect,
        "unanswered": unanswered,
        "total_marks": total_marks,
        "obtained_marks": obtained_marks,
        "percentage": percentage,
        "pass_percentage": pass_pct,
        "passed": passed,
    }


def start_authenticated_session(user_row):
    """Regenerate session state cleanly on login to mitigate session fixation."""
    csrf_tok = secrets.token_hex(32)
    session.clear()
    session.permanent = True
    session["user_id"] = user_row["id"]
    session["user_name"] = user_row["name"]
    session["user_email"] = user_row["email"]
    session["role"] = user_row["role"]
    session["csrf_token"] = csrf_tok


# ---------------------------------------------------------------------------
# Public Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    db = get_db()
    stats = {
        "exams": db.execute("SELECT COUNT(*) FROM exams WHERE status = 'active'").fetchone()[0],
        "questions": db.execute("SELECT COUNT(*) FROM questions").fetchone()[0],
        "students": db.execute("SELECT COUNT(*) FROM users WHERE role = 'student'").fetchone()[0],
    }
    return render_template("index.html", stats=stats)


@app.route("/robots.txt")
def robots_txt():
    base_url = request.url_root.rstrip("/")
    content = "\n".join(
        [
            "User-agent: *",
            "Allow: /",
            "Disallow: /admin/",
            "Disallow: /student/dashboard",
            "Disallow: /student/results",
            "Disallow: /exam/",
            "Disallow: /result/",
            "Disallow: /api/",
            f"Sitemap: {base_url}/sitemap.xml",
            "",
        ]
    )
    return Response(content, mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    base_url = request.url_root.rstrip("/")
    public_paths = [
        "/",
        "/student/login",
        "/student/register",
        "/admin/login",
    ]
    urls = "\n".join(
        f"  <url><loc>{base_url}{path}</loc><changefreq>weekly</changefreq><priority>{'1.0' if path == '/' else '0.7'}</priority></url>"
        for path in public_paths
    )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{urls}\n"
        "</urlset>\n"
    )
    return Response(xml, mimetype="application/xml")


# ---------------------------------------------------------------------------
# Authentication Routes
# ---------------------------------------------------------------------------
@app.route("/student/register", methods=["GET", "POST"])
def student_register():
    if session.get("role") == "student":
        return redirect(url_for("student_dashboard"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        errors = []
        if len(name) < 2 or len(name) > 80:
            errors.append("Full name must be between 2 and 80 characters.")
        if not EMAIL_REGEX.match(email):
            errors.append("Please enter a valid email address.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters long.")
        if password != confirm_password:
            errors.append("Password and confirm password do not match.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("student_register.html", form_data={"name": name, "email": email})

        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            flash("An account with this email already exists. Please log in.", "warning")
            return render_template("student_register.html", form_data={"name": name, "email": email})

        db.execute(
            """
            INSERT INTO users (name, email, password_hash, role, created_at)
            VALUES (?, ?, ?, 'student', ?)
            """,
            (name, email, generate_password_hash(password), utc_now_iso()),
        )
        db.commit()
        flash("Registration successful! Please log in with your credentials.", "success")
        return redirect(url_for("student_login"))

    return render_template("student_register.html", form_data={})


@app.route("/student/login", methods=["GET", "POST"])
def student_login():
    if session.get("role") == "student":
        return redirect(url_for("student_dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Both email and password are required.", "danger")
            return render_template("student_login.html", email=email)

        db = get_db()
        user = db.execute(
            "SELECT id, name, email, password_hash, role FROM users WHERE email = ? AND role = 'student'",
            (email,),
        ).fetchone()

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid student email or password.", "danger")
            return render_template("student_login.html", email=email)

        start_authenticated_session(user)
        flash(f"Welcome back, {user['name']}!", "success")
        return redirect(url_for("student_dashboard"))

    return render_template("student_login.html", email="")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Both email and password are required.", "danger")
            return render_template("admin_login.html", email=email)

        db = get_db()
        user = db.execute(
            "SELECT id, name, email, password_hash, role FROM users WHERE email = ? AND role = 'admin'",
            (email,),
        ).fetchone()

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid administrator credentials.", "danger")
            return render_template("admin_login.html", email=email)

        start_authenticated_session(user)
        flash("Signed in to Admin Control Panel.", "success")
        return redirect(url_for("admin_dashboard"))

    return render_template("admin_login.html", email="")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    role = session.get("role")
    session.clear()
    flash("You have been logged out securely.", "info")
    if role == "admin":
        return redirect(url_for("admin_login"))
    return redirect(url_for("student_login"))


# ---------------------------------------------------------------------------
# Admin Routes
# ---------------------------------------------------------------------------
@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    db = get_db()

    # Auto-finalize any overdue in-progress attempts before showing stats
    _finalize_all_overdue_attempts(db)

    stats = {
        "total_students": db.execute("SELECT COUNT(*) FROM users WHERE role = 'student'").fetchone()[0],
        "total_exams": db.execute("SELECT COUNT(*) FROM exams").fetchone()[0],
        "total_questions": db.execute("SELECT COUNT(*) FROM questions").fetchone()[0],
        "total_attempts": db.execute("SELECT COUNT(*) FROM exam_attempts").fetchone()[0],
    }

    recent_exams = db.execute(
        """
        SELECT e.*,
               COUNT(DISTINCT q.id) AS question_count,
               COUNT(DISTINCT ea.id) AS attempt_count
        FROM exams e
        LEFT JOIN questions q ON q.exam_id = e.id
        LEFT JOIN exam_attempts ea ON ea.exam_id = e.id
        GROUP BY e.id
        ORDER BY e.created_at DESC, e.id DESC
        LIMIT 5
        """
    ).fetchall()

    recent_results = db.execute(
        """
        SELECT ea.id, ea.score, ea.status, ea.start_time, ea.end_time,
               u.name AS student_name, u.email AS student_email,
               e.title AS exam_title,
               COALESCE((SELECT SUM(marks) FROM questions WHERE exam_id = e.id), e.total_marks) AS max_marks,
               e.pass_percentage
        FROM exam_attempts ea
        JOIN users u ON u.id = ea.student_id
        JOIN exams e ON e.id = ea.exam_id
        ORDER BY ea.start_time DESC, ea.id DESC
        LIMIT 6
        """
    ).fetchall()

    return render_template(
        "admin_dashboard.html",
        stats=stats,
        recent_exams=recent_exams,
        recent_results=recent_results,
    )


def _finalize_all_overdue_attempts(db):
    """Background-free sweep to mark any overdue in_progress attempts as expired."""
    rows = db.execute(
        """
        SELECT ea.id, ea.start_time, ea.status, e.duration
        FROM exam_attempts ea
        JOIN exams e ON e.id = ea.exam_id
        WHERE ea.status = 'in_progress'
        """
    ).fetchall()
    for row in rows:
        remaining, deadline_dt = get_remaining_seconds(row, row)
        if remaining <= 0:
            finalize_attempt(
                db,
                row["id"],
                final_status="expired",
                end_time_iso=deadline_dt.replace(microsecond=0).isoformat(),
            )


@app.route("/admin/exams")
@admin_required
def manage_exams():
    db = get_db()
    exams = db.execute(
        """
        SELECT e.*,
               COUNT(DISTINCT q.id) AS question_count,
               COALESCE((SELECT SUM(marks) FROM questions WHERE exam_id = e.id), 0) AS question_marks_sum,
               COUNT(DISTINCT ea.id) AS attempt_count
        FROM exams e
        LEFT JOIN questions q ON q.exam_id = e.id
        LEFT JOIN exam_attempts ea ON ea.exam_id = e.id
        GROUP BY e.id
        ORDER BY e.id DESC
        """
    ).fetchall()
    return render_template("manage_exams.html", exams=exams)


def _validate_exam_form(form):
    title = form.get("title", "").strip()
    description = form.get("description", "").strip()
    duration_raw = form.get("duration", "").strip()
    total_marks_raw = form.get("total_marks", "").strip()
    pass_pct_raw = form.get("pass_percentage", "40").strip()
    status = form.get("status", "active").strip().lower()

    errors = []
    if len(title) < 3 or len(title) > 120:
        errors.append("Exam title must be between 3 and 120 characters.")
    if len(description) < 5:
        errors.append("Please provide a short exam description (at least 5 characters).")
    try:
        duration = int(duration_raw)
        if duration < 1 or duration > 300:
            errors.append("Duration must be between 1 and 300 minutes.")
    except ValueError:
        duration = 0
        errors.append("Duration must be a valid whole number of minutes.")
    try:
        total_marks = int(total_marks_raw)
        if total_marks < 1 or total_marks > 1000:
            errors.append("Maximum marks must be between 1 and 1000.")
    except ValueError:
        total_marks = 0
        errors.append("Maximum marks must be a valid whole number.")
    try:
        pass_percentage = float(pass_pct_raw)
        if pass_percentage < 0 or pass_percentage > 100:
            errors.append("Pass percentage must be between 0 and 100.")
    except ValueError:
        pass_percentage = 40.0
        errors.append("Pass percentage must be a valid number.")

    if status not in {"active", "inactive"}:
        errors.append("Invalid exam status selected.")

    data = {
        "title": title,
        "description": description,
        "duration": duration_raw,
        "total_marks": total_marks_raw,
        "pass_percentage": pass_pct_raw,
        "status": status,
    }
    parsed = {
        "title": title,
        "description": description,
        "duration": duration,
        "total_marks": total_marks,
        "pass_percentage": pass_percentage,
        "status": status,
    }
    return errors, data, parsed


@app.route("/admin/exams/add", methods=["GET", "POST"])
@admin_required
def add_exam():
    if request.method == "POST":
        errors, form_data, parsed = _validate_exam_form(request.form)
        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("add_exam.html", mode="add", exam=form_data)

        db = get_db()
        cursor = db.execute(
            """
            INSERT INTO exams (title, description, duration, total_marks, pass_percentage, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parsed["title"],
                parsed["description"],
                parsed["duration"],
                parsed["total_marks"],
                parsed["pass_percentage"],
                parsed["status"],
                utc_now_iso(),
            ),
        )
        db.commit()
        flash("Examination created successfully! You can now add MCQ questions.", "success")
        return redirect(url_for("manage_questions", exam_id=cursor.lastrowid))

    return render_template(
        "add_exam.html",
        mode="add",
        exam={"status": "active", "duration": 15, "total_marks": 10, "pass_percentage": 40},
    )


@app.route("/admin/exams/<int:exam_id>/edit", methods=["GET", "POST"])
@admin_required
def edit_exam(exam_id):
    db = get_db()
    exam = db.execute("SELECT * FROM exams WHERE id = ?", (exam_id,)).fetchone()
    if not exam:
        abort(404)

    if request.method == "POST":
        errors, form_data, parsed = _validate_exam_form(request.form)
        if errors:
            for err in errors:
                flash(err, "danger")
            form_data["id"] = exam_id
            return render_template("add_exam.html", mode="edit", exam=form_data)

        db.execute(
            """
            UPDATE exams
            SET title = ?, description = ?, duration = ?, total_marks = ?, pass_percentage = ?, status = ?
            WHERE id = ?
            """,
            (
                parsed["title"],
                parsed["description"],
                parsed["duration"],
                parsed["total_marks"],
                parsed["pass_percentage"],
                parsed["status"],
                exam_id,
            ),
        )
        db.commit()
        flash("Examination updated successfully.", "success")
        return redirect(url_for("manage_exams"))

    return render_template("add_exam.html", mode="edit", exam=dict(exam))


@app.route("/admin/exams/<int:exam_id>/delete", methods=["POST"])
@admin_required
def delete_exam(exam_id):
    db = get_db()
    exam = db.execute("SELECT id, title FROM exams WHERE id = ?", (exam_id,)).fetchone()
    if not exam:
        flash("Examination not found.", "warning")
        return redirect(url_for("manage_exams"))

    db.execute("DELETE FROM exams WHERE id = ?", (exam_id,))
    db.commit()
    flash(f'Examination "{exam["title"]}" has been deleted.', "info")
    return redirect(url_for("manage_exams"))


def _validate_question_form(form):
    question_text = form.get("question_text", "").strip()
    option_a = form.get("option_a", "").strip()
    option_b = form.get("option_b", "").strip()
    option_c = form.get("option_c", "").strip()
    option_d = form.get("option_d", "").strip()
    correct_answer = form.get("correct_answer", "").strip().upper()
    marks_raw = form.get("marks", "1").strip()

    errors = []
    if len(question_text) < 5:
        errors.append("Question text must be at least 5 characters long.")
    if not all([option_a, option_b, option_c, option_d]):
        errors.append("All four options (A, B, C, and D) are required.")
    if correct_answer not in VALID_OPTIONS:
        errors.append("Correct answer must be one of A, B, C, or D.")
    try:
        marks = int(marks_raw)
        if marks < 1 or marks > 100:
            errors.append("Question marks must be between 1 and 100.")
    except ValueError:
        marks = 1
        errors.append("Marks must be a valid positive integer.")

    return errors, {
        "question_text": question_text,
        "option_a": option_a,
        "option_b": option_b,
        "option_c": option_c,
        "option_d": option_d,
        "correct_answer": correct_answer,
        "marks": marks,
    }


@app.route("/admin/exams/<int:exam_id>/questions", methods=["GET", "POST"])
@admin_required
def manage_questions(exam_id):
    db = get_db()
    exam = db.execute("SELECT * FROM exams WHERE id = ?", (exam_id,)).fetchone()
    if not exam:
        abort(404)

    if request.method == "POST":
        errors, parsed = _validate_question_form(request.form)
        if errors:
            for err in errors:
                flash(err, "danger")
        else:
            db.execute(
                """
                INSERT INTO questions
                    (exam_id, question_text, option_a, option_b, option_c, option_d, correct_answer, marks)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    exam_id,
                    parsed["question_text"],
                    parsed["option_a"],
                    parsed["option_b"],
                    parsed["option_c"],
                    parsed["option_d"],
                    parsed["correct_answer"],
                    parsed["marks"],
                ),
            )
            db.commit()
            flash("Question added successfully.", "success")
            return redirect(url_for("manage_questions", exam_id=exam_id))

    questions = db.execute(
        "SELECT * FROM questions WHERE exam_id = ? ORDER BY id ASC",
        (exam_id,),
    ).fetchall()
    marks_sum = sum(q["marks"] for q in questions)
    return render_template(
        "manage_questions.html",
        exam=exam,
        questions=questions,
        marks_sum=marks_sum,
    )


@app.route("/admin/questions/<int:question_id>/edit", methods=["POST"])
@admin_required
def edit_question(question_id):
    db = get_db()
    question = db.execute("SELECT * FROM questions WHERE id = ?", (question_id,)).fetchone()
    if not question:
        abort(404)

    errors, parsed = _validate_question_form(request.form)
    if errors:
        for err in errors:
            flash(err, "danger")
        return redirect(url_for("manage_questions", exam_id=question["exam_id"]))

    db.execute(
        """
        UPDATE questions
        SET question_text = ?, option_a = ?, option_b = ?, option_c = ?, option_d = ?,
            correct_answer = ?, marks = ?
        WHERE id = ?
        """,
        (
            parsed["question_text"],
            parsed["option_a"],
            parsed["option_b"],
            parsed["option_c"],
            parsed["option_d"],
            parsed["correct_answer"],
            parsed["marks"],
            question_id,
        ),
    )
    db.commit()
    flash("Question updated successfully.", "success")
    return redirect(url_for("manage_questions", exam_id=question["exam_id"]))


@app.route("/admin/questions/<int:question_id>/delete", methods=["POST"])
@admin_required
def delete_question(question_id):
    db = get_db()
    question = db.execute(
        "SELECT id, exam_id FROM questions WHERE id = ?",
        (question_id,),
    ).fetchone()
    if not question:
        flash("Question not found.", "warning")
        return redirect(url_for("manage_exams"))

    db.execute("DELETE FROM questions WHERE id = ?", (question_id,))
    db.commit()
    flash("Question deleted successfully.", "info")
    return redirect(url_for("manage_questions", exam_id=question["exam_id"]))


@app.route("/admin/students")
@admin_required
def manage_students():
    db = get_db()
    _finalize_all_overdue_attempts(db)

    students = db.execute(
        """
        SELECT u.id, u.name, u.email, u.created_at,
               COUNT(ea.id) AS total_attempts,
               SUM(CASE WHEN ea.status IN ('submitted', 'expired') THEN 1 ELSE 0 END) AS completed_attempts,
               COALESCE(ROUND(AVG(
                   CASE WHEN ea.status IN ('submitted', 'expired') THEN
                       (ea.score * 100.0) / NULLIF(
                           COALESCE((SELECT SUM(marks) FROM questions WHERE exam_id = ea.exam_id), 0), 0
                       )
                   END
               ), 1), 0) AS avg_percentage
        FROM users u
        LEFT JOIN exam_attempts ea ON ea.student_id = u.id
        WHERE u.role = 'student'
        GROUP BY u.id
        ORDER BY u.created_at DESC, u.id DESC
        """
    ).fetchall()
    return render_template("manage_students.html", students=students)


@app.route("/admin/results")
@admin_required
def admin_results():
    db = get_db()
    _finalize_all_overdue_attempts(db)

    exam_filter = request.args.get("exam_id", "").strip()
    exams = db.execute("SELECT id, title FROM exams ORDER BY title ASC").fetchall()

    query = """
        SELECT ea.id, ea.student_id, ea.exam_id, ea.score, ea.status,
               ea.start_time, ea.end_time,
               u.name AS student_name, u.email AS student_email,
               e.title AS exam_title, e.pass_percentage,
               COALESCE((SELECT SUM(marks) FROM questions WHERE exam_id = e.id), e.total_marks) AS max_marks
        FROM exam_attempts ea
        JOIN users u ON u.id = ea.student_id
        JOIN exams e ON e.id = ea.exam_id
    """
    params = []
    selected_exam_id = None
    if exam_filter.isdigit():
        selected_exam_id = int(exam_filter)
        query += " WHERE ea.exam_id = ?"
        params.append(selected_exam_id)

    query += " ORDER BY ea.start_time DESC, ea.id DESC"
    rows = db.execute(query, params).fetchall()

    results = []
    pass_count = 0
    for row in rows:
        max_marks = row["max_marks"] or 0
        pct = round((row["score"] / max_marks) * 100, 1) if max_marks > 0 else 0.0
        passed = row["status"] in ("submitted", "expired") and pct >= float(row["pass_percentage"])
        if passed:
            pass_count += 1
        results.append({**dict(row), "percentage": pct, "passed": passed})

    return render_template(
        "admin_results.html",
        results=results,
        exams=exams,
        selected_exam_id=selected_exam_id,
        pass_count=pass_count,
    )


# ---------------------------------------------------------------------------
# Student Routes
# ---------------------------------------------------------------------------
@app.route("/student/dashboard")
@student_required
def student_dashboard():
    db = get_db()
    student_id = session["user_id"]

    # Ensure any expired attempts belonging to this student are finalized
    in_progress_rows = db.execute(
        """
        SELECT ea.id, ea.start_time, ea.status, e.duration
        FROM exam_attempts ea
        JOIN exams e ON e.id = ea.exam_id
        WHERE ea.student_id = ? AND ea.status = 'in_progress'
        """,
        (student_id,),
    ).fetchall()
    for row in in_progress_rows:
        remaining, deadline_dt = get_remaining_seconds(row, row)
        if remaining <= 0:
            finalize_attempt(
                db,
                row["id"],
                final_status="expired",
                end_time_iso=deadline_dt.replace(microsecond=0).isoformat(),
            )

    exams = db.execute(
        """
        SELECT e.*,
               COUNT(q.id) AS question_count,
               COALESCE(SUM(q.marks), e.total_marks) AS effective_marks,
               ea.id AS attempt_id,
               ea.status AS attempt_status,
               ea.score AS attempt_score
        FROM exams e
        LEFT JOIN questions q ON q.exam_id = e.id
        LEFT JOIN exam_attempts ea ON ea.exam_id = e.id AND ea.student_id = ?
        WHERE e.status = 'active'
        GROUP BY e.id
        ORDER BY e.created_at DESC, e.id DESC
        """,
        (student_id,),
    ).fetchall()

    recent_results = db.execute(
        """
        SELECT ea.id, ea.score, ea.status, ea.start_time, ea.end_time,
               e.title AS exam_title, e.pass_percentage,
               COALESCE((SELECT SUM(marks) FROM questions WHERE exam_id = e.id), e.total_marks) AS max_marks
        FROM exam_attempts ea
        JOIN exams e ON e.id = ea.exam_id
        WHERE ea.student_id = ? AND ea.status IN ('submitted', 'expired')
        ORDER BY ea.end_time DESC, ea.id DESC
        LIMIT 5
        """,
        (student_id,),
    ).fetchall()

    completed_count = len(
        db.execute(
            "SELECT id FROM exam_attempts WHERE student_id = ? AND status IN ('submitted', 'expired')",
            (student_id,),
        ).fetchall()
    )
    pct_values = []
    for r in recent_results:
        if r["max_marks"] and r["max_marks"] > 0:
            pct_values.append((r["score"] / r["max_marks"]) * 100.0)
    avg_pct = round(sum(pct_values) / len(pct_values), 1) if pct_values else 0.0

    return render_template(
        "student_dashboard.html",
        exams=exams,
        recent_results=recent_results,
        stats={
            "available_exams": len(exams),
            "completed_exams": completed_count,
            "avg_percentage": avg_pct,
        },
    )


@app.route("/exam/<int:exam_id>/instructions")
@student_required
def exam_instructions(exam_id):
    db = get_db()
    exam = db.execute(
        """
        SELECT e.*,
               COUNT(q.id) AS question_count,
               COALESCE(SUM(q.marks), 0) AS question_marks_sum
        FROM exams e
        LEFT JOIN questions q ON q.exam_id = e.id
        WHERE e.id = ?
        GROUP BY e.id
        """,
        (exam_id,),
    ).fetchone()
    if not exam:
        abort(404)

    if exam["status"] != "active":
        flash("This examination is currently not available.", "warning")
        return redirect(url_for("student_dashboard"))

    attempt = db.execute(
        "SELECT * FROM exam_attempts WHERE student_id = ? AND exam_id = ?",
        (session["user_id"], exam_id),
    ).fetchone()

    remaining_seconds = None
    if attempt:
        is_done, remaining_seconds, _ = auto_finalize_if_expired(db, attempt, exam)
        if is_done:
            flash("You have already completed this examination. Viewing your result.", "info")
            return redirect(url_for("view_result", attempt_id=attempt["id"]))

    return render_template(
        "exam_instructions.html",
        exam=exam,
        attempt=attempt,
        remaining_seconds=remaining_seconds,
    )


@app.route("/exam/<int:exam_id>/start", methods=["POST"])
@student_required
def start_exam(exam_id):
    db = get_db()
    exam = db.execute("SELECT * FROM exams WHERE id = ?", (exam_id,)).fetchone()
    if not exam:
        abort(404)
    if exam["status"] != "active":
        flash("This examination is not currently active.", "warning")
        return redirect(url_for("student_dashboard"))

    question_rows = db.execute(
        "SELECT id FROM questions WHERE exam_id = ? ORDER BY id ASC",
        (exam_id,),
    ).fetchall()
    if not question_rows:
        flash("This examination does not have any questions yet.", "warning")
        return redirect(url_for("student_dashboard"))

    existing_attempt = db.execute(
        "SELECT * FROM exam_attempts WHERE student_id = ? AND exam_id = ?",
        (session["user_id"], exam_id),
    ).fetchone()

    if existing_attempt:
        is_done, _, _ = auto_finalize_if_expired(db, existing_attempt, exam)
        if is_done:
            flash("Duplicate attempt prevented: you have already submitted this exam.", "warning")
            return redirect(url_for("view_result", attempt_id=existing_attempt["id"]))
        # Resume existing attempt without resetting timer or question order
        return redirect(url_for("take_exam", attempt_id=existing_attempt["id"]))

    # Randomize question order uniquely for this attempt and save it in DB
    q_ids = [row["id"] for row in question_rows]
    random.shuffle(q_ids)

    cursor = db.execute(
        """
        INSERT INTO exam_attempts (student_id, exam_id, start_time, status, question_order, marked_review)
        VALUES (?, ?, ?, 'in_progress', ?, '[]')
        """,
        (session["user_id"], exam_id, utc_now_iso(), json.dumps(q_ids)),
    )
    db.commit()
    return redirect(url_for("take_exam", attempt_id=cursor.lastrowid))


@app.route("/exam/attempt/<int:attempt_id>")
@student_required
def take_exam(attempt_id):
    db = get_db()
    attempt = db.execute("SELECT * FROM exam_attempts WHERE id = ?", (attempt_id,)).fetchone()
    if not attempt:
        abort(404)
    if attempt["student_id"] != session["user_id"]:
        abort(403)

    exam = db.execute("SELECT * FROM exams WHERE id = ?", (attempt["exam_id"],)).fetchone()
    if not exam:
        abort(404)

    is_done, remaining_seconds, deadline_dt = auto_finalize_if_expired(db, attempt, exam)
    if is_done:
        flash("This examination attempt has ended.", "info")
        return redirect(url_for("view_result", attempt_id=attempt_id))

    # IMPORTANT SECURITY: Never select or expose `correct_answer` during active exam
    raw_questions = db.execute(
        """
        SELECT id, exam_id, question_text, option_a, option_b, option_c, option_d, marks
        FROM questions
        WHERE exam_id = ?
        """,
        (exam["id"],),
    ).fetchall()
    q_map = {q["id"]: dict(q) for q in raw_questions}

    try:
        ordered_ids = json.loads(attempt["question_order"] or "[]")
    except json.JSONDecodeError:
        ordered_ids = []

    ordered_questions = []
    seen = set()
    for qid in ordered_ids:
        if qid in q_map and qid not in seen:
            ordered_questions.append(q_map[qid])
            seen.add(qid)
    # Include any newly added questions at the end safely
    for qid, qdata in q_map.items():
        if qid not in seen:
            ordered_questions.append(qdata)

    saved_rows = db.execute(
        "SELECT question_id, selected_answer FROM student_answers WHERE attempt_id = ?",
        (attempt_id,),
    ).fetchall()
    saved_answers = {row["question_id"]: row["selected_answer"] for row in saved_rows if row["selected_answer"]}

    try:
        marked_review = json.loads(attempt["marked_review"] or "[]")
    except json.JSONDecodeError:
        marked_review = []

    return render_template(
        "take_exam.html",
        attempt=attempt,
        exam=exam,
        questions=ordered_questions,
        saved_answers=saved_answers,
        marked_review=marked_review,
        remaining_seconds=remaining_seconds,
        deadline_iso=deadline_dt.replace(microsecond=0).isoformat(),
    )


@app.route("/api/attempt/<int:attempt_id>/save-answer", methods=["POST"])
@student_required
def save_answer(attempt_id):
    db = get_db()
    attempt = db.execute("SELECT * FROM exam_attempts WHERE id = ?", (attempt_id,)).fetchone()
    if not attempt:
        return jsonify({"ok": False, "error": "Attempt not found."}), 404
    if attempt["student_id"] != session["user_id"]:
        return jsonify({"ok": False, "error": "Unauthorized."}), 403

    exam = db.execute("SELECT * FROM exams WHERE id = ?", (attempt["exam_id"],)).fetchone()
    is_done, remaining_seconds, _ = auto_finalize_if_expired(db, attempt, exam)
    if is_done:
        return jsonify({
            "ok": False,
            "expired": True,
            "error": "Time is up. Your examination has been submitted automatically.",
            "redirect_url": url_for("view_result", attempt_id=attempt_id),
        }), 409

    payload = request.get_json(silent=True) or {}
    question_id = payload.get("question_id")
    selected_answer = payload.get("selected_answer")

    try:
        question_id = int(question_id)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Invalid question ID."}), 400

    # Verify question belongs to this attempt's exam
    q_exists = db.execute(
        "SELECT id FROM questions WHERE id = ? AND exam_id = ?",
        (question_id, attempt["exam_id"]),
    ).fetchone()
    if not q_exists:
        return jsonify({"ok": False, "error": "Question does not belong to this exam."}), 400

    if selected_answer is None or selected_answer == "":
        db.execute(
            "DELETE FROM student_answers WHERE attempt_id = ? AND question_id = ?",
            (attempt_id, question_id),
        )
        db.commit()
        return jsonify({"ok": True, "selected_answer": None, "remaining_seconds": remaining_seconds})

    selected_answer = str(selected_answer).upper().strip()
    if selected_answer not in VALID_OPTIONS:
        return jsonify({"ok": False, "error": "Invalid answer option."}), 400

    db.execute(
        """
        INSERT INTO student_answers (attempt_id, question_id, selected_answer)
        VALUES (?, ?, ?)
        ON CONFLICT(attempt_id, question_id)
        DO UPDATE SET selected_answer = excluded.selected_answer
        """,
        (attempt_id, question_id, selected_answer),
    )
    db.commit()
    return jsonify({
        "ok": True,
        "selected_answer": selected_answer,
        "remaining_seconds": remaining_seconds,
    })


@app.route("/api/attempt/<int:attempt_id>/toggle-review", methods=["POST"])
@student_required
def toggle_review(attempt_id):
    db = get_db()
    attempt = db.execute("SELECT * FROM exam_attempts WHERE id = ?", (attempt_id,)).fetchone()
    if not attempt:
        return jsonify({"ok": False, "error": "Attempt not found."}), 404
    if attempt["student_id"] != session["user_id"]:
        return jsonify({"ok": False, "error": "Unauthorized."}), 403

    exam = db.execute("SELECT * FROM exams WHERE id = ?", (attempt["exam_id"],)).fetchone()
    is_done, remaining_seconds, _ = auto_finalize_if_expired(db, attempt, exam)
    if is_done:
        return jsonify({
            "ok": False,
            "expired": True,
            "redirect_url": url_for("view_result", attempt_id=attempt_id),
        }), 409

    payload = request.get_json(silent=True) or {}
    try:
        question_id = int(payload.get("question_id"))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Invalid question ID."}), 400

    q_exists = db.execute(
        "SELECT id FROM questions WHERE id = ? AND exam_id = ?",
        (question_id, attempt["exam_id"]),
    ).fetchone()
    if not q_exists:
        return jsonify({"ok": False, "error": "Question does not belong to this exam."}), 400

    try:
        marked = set(json.loads(attempt["marked_review"] or "[]"))
    except json.JSONDecodeError:
        marked = set()

    if question_id in marked:
        marked.remove(question_id)
        is_marked = False
    else:
        marked.add(question_id)
        is_marked = True

    db.execute(
        "UPDATE exam_attempts SET marked_review = ? WHERE id = ?",
        (json.dumps(sorted(marked)), attempt_id),
    )
    db.commit()
    return jsonify({
        "ok": True,
        "marked": is_marked,
        "remaining_seconds": remaining_seconds,
    })


@app.route("/exam/attempt/<int:attempt_id>/submit", methods=["POST"])
@student_required
def submit_exam(attempt_id):
    db = get_db()
    attempt = db.execute("SELECT * FROM exam_attempts WHERE id = ?", (attempt_id,)).fetchone()
    if not attempt:
        abort(404)
    if attempt["student_id"] != session["user_id"]:
        abort(403)

    if attempt["status"] != "in_progress":
        flash("Duplicate submission blocked: this examination was already submitted.", "warning")
        return redirect(url_for("view_result", attempt_id=attempt_id))

    exam = db.execute("SELECT * FROM exams WHERE id = ?", (attempt["exam_id"],)).fetchone()
    start_dt = parse_utc(attempt["start_time"])
    deadline_dt = start_dt + timedelta(minutes=int(exam["duration"]))
    now_dt = datetime.now(timezone.utc)

    # Save any final answer included in the form payload as a safety net (only if within deadline + grace)
    is_auto = request.form.get("auto_submit") == "1"
    past_deadline = now_dt > (deadline_dt + timedelta(seconds=Config.SUBMIT_GRACE_SECONDS))
    final_status = "expired" if (past_deadline or is_auto) else "submitted"
    end_time_iso = (
        deadline_dt.replace(microsecond=0).isoformat()
        if past_deadline
        else now_dt.replace(microsecond=0).isoformat()
    )

    was_finalized = finalize_attempt(db, attempt_id, final_status=final_status, end_time_iso=end_time_iso)
    if not was_finalized:
        flash("This examination was already submitted.", "warning")
    elif final_status == "expired":
        flash("Time expired! Your examination was submitted automatically.", "info")
    else:
        flash("Examination submitted successfully! Here is your result.", "success")

    return redirect(url_for("view_result", attempt_id=attempt_id))


@app.route("/result/<int:attempt_id>")
@login_required
def view_result(attempt_id):
    db = get_db()
    attempt = db.execute("SELECT * FROM exam_attempts WHERE id = ?", (attempt_id,)).fetchone()
    if not attempt:
        abort(404)

    # Strict access control: student can only view own result; admin can view all
    if session.get("role") != "admin" and attempt["student_id"] != session.get("user_id"):
        abort(403)

    exam = db.execute("SELECT * FROM exams WHERE id = ?", (attempt["exam_id"],)).fetchone()
    if attempt["status"] == "in_progress":
        is_done, _, _ = auto_finalize_if_expired(db, attempt, exam)
        if not is_done:
            if session.get("role") == "student":
                flash("Your examination is still in progress. Please submit first.", "warning")
                return redirect(url_for("take_exam", attempt_id=attempt_id))
            flash("This attempt is still in progress.", "info")

    breakdown = calculate_attempt_breakdown(db, attempt_id)
    return render_template("result.html", breakdown=breakdown)


@app.route("/student/results")
@student_required
def result_history():
    db = get_db()
    student_id = session["user_id"]

    # Ensure overdue attempts are finalized
    in_progress_rows = db.execute(
        """
        SELECT ea.id, ea.start_time, ea.status, e.duration
        FROM exam_attempts ea
        JOIN exams e ON e.id = ea.exam_id
        WHERE ea.student_id = ? AND ea.status = 'in_progress'
        """,
        (student_id,),
    ).fetchall()
    for row in in_progress_rows:
        remaining, deadline_dt = get_remaining_seconds(row, row)
        if remaining <= 0:
            finalize_attempt(
                db,
                row["id"],
                final_status="expired",
                end_time_iso=deadline_dt.replace(microsecond=0).isoformat(),
            )

    rows = db.execute(
        """
        SELECT ea.id, ea.score, ea.status, ea.start_time, ea.end_time,
               e.title AS exam_title, e.duration, e.pass_percentage,
               COALESCE((SELECT SUM(marks) FROM questions WHERE exam_id = e.id), e.total_marks) AS max_marks,
               (SELECT COUNT(*) FROM questions WHERE exam_id = e.id) AS total_questions
        FROM exam_attempts ea
        JOIN exams e ON e.id = ea.exam_id
        WHERE ea.student_id = ?
        ORDER BY ea.start_time DESC, ea.id DESC
        """,
        (student_id,),
    ).fetchall()

    history = []
    for row in rows:
        max_marks = row["max_marks"] or 0
        pct = round((row["score"] / max_marks) * 100, 1) if max_marks > 0 else 0.0
        passed = row["status"] in ("submitted", "expired") and pct >= float(row["pass_percentage"])
        history.append({**dict(row), "percentage": pct, "passed": passed})

    return render_template("result_history.html", history=history)


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(e):
    return render_template(
        "error.html",
        code=403,
        title="Access Forbidden",
        message="You do not have permission to access this resource or perform this action.",
    ), 403


@app.errorhandler(404)
def not_found(e):
    return render_template(
        "error.html",
        code=404,
        title="Page Not Found",
        message="The page or record you requested could not be found.",
    ), 404


@app.errorhandler(500)
def server_error(e):
    return render_template(
        "error.html",
        code=500,
        title="Internal Server Error",
        message="Something went wrong on the server. Please try again later.",
    ), 500


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
