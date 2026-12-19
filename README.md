# ARPIT SECURE EXAM (Secure Online Examination System)

A complete, responsive, full-stack **Secure Online Examination System** (**ARPIT SECURE EXAM**) built with **Python (Flask)**, **SQLite**, **HTML5/CSS3**, **JavaScript**, and **Bootstrap 5**. Designed for B.Tech Computer Science 3rd Year mini-project demonstrations and practical examinations.

---

## Default Admin Credentials

> The default administrator account is automatically created (with a **Werkzeug-hashed** password) when the application starts for the first time.

- **Admin Login URL:** `http://127.0.0.1:5000/admin/login`
- **Email:** `admin@examportal.edu`
- **Password:** `Admin@123`

> **Note:** Students can create their own accounts via the **Student Registration** page (`/student/register`). No passwords are ever stored in plain text.

---

## Pre-Seeded Sample Data

On first launch, `database.py` automatically creates `instance/exam_system.db` and seeds:
- **1 default Admin account** (`admin@examportal.edu`)
- **3 active Computer Science examinations** (10 MCQs each — **30 total questions**):
  1. **Python Programming Fundamentals** (15 min, 10 marks)
  2. **DBMS & Operating Systems** (15 min, 20 marks)
  3. **Computer Networks & Data Structures** (15 min, 10 marks)

---

## Key Features

### Administrator Module
- Secure Admin Login with role verification
- Dashboard statistics (Total Students, Examinations, Questions, Exam Attempts)
- Create, edit, publish/unpublish (`active`/`inactive`), and delete examinations with confirmation modals
- Add, edit, and delete MCQ questions with four options, correct answer, and marks
- View all registered students with attempt counts and average scores
- View and filter all student examination results with detailed score reports

### Student Module
- Student Registration & Login with server-side validation
- Student Dashboard showing available exams, attempt status, and recent results
- Examination Instructions page with rule agreement checkbox
- Interactive MCQ Examination Interface:
  - Server-synced countdown timer
  - Previous, Next, Clear Answer, Mark for Review, and Submit controls
  - Color-coded Question Navigation Grid (Attempted / Unanswered / Marked for Review / Attempted & Marked)
  - Automatic answer saving to SQLite via AJAX
  - Confirmation modal before final submission
  - Automatic submission when time expires
- Detailed Result Page (total questions, attempted, correct, incorrect, unanswered, total marks, obtained marks, percentage, pass/fail, printable report)
- Student Examination History page

### Security Features
1. **Password Hashing:** `werkzeug.security.generate_password_hash` & `check_password_hash`
2. **Secure Sessions:** HTTP-only, SameSite=`Lax`, persistent secret key, session regeneration on login
3. **Role-Based Access Control (RBAC):** Decorators restrict Admin and Student routes (`403 Forbidden`)
4. **Server-Side Input Validation:** Validates emails, passwords, durations, marks, options, and statuses
5. **Duplicate Submission Prevention:** Unique `(student_id, exam_id)` attempt constraint + atomic `UPDATE ... WHERE status = 'in_progress'`
6. **Randomized Question Order:** Shuffled per attempt and stored in DB so order stays consistent on reload
7. **Answer Protection:** `correct_answer` is **never** queried or sent to the browser during an active exam
8. **Server-Side Evaluation:** All scores are computed strictly on the Flask backend
9. **Unauthorized Result Protection:** Students can only access their own result URLs; Admin can view all
10. **CSRF Protection:** Per-session token verified with `hmac.compare_digest` on all `POST` forms & AJAX calls
11. **Server-Side Timer Validation:** UTC deadline checked on every page load, answer save, review toggle, and submit
12. **SQL Injection Protection:** Parameterized SQLite queries (`?`) everywhere + foreign keys enabled
13. **Security Headers:** `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`

---

## Project Structure

```text
Secure_Online_Exam_System/
├── app.py                  # Flask application, routes, RBAC, CSRF, timer & evaluation
├── config.py               # App configuration, secret key & default admin settings
├── database.py             # SQLite connection, schema creation & initial sample seeding
├── requirements.txt        # Python dependencies
├── README.md               # Setup and usage documentation
├── VIVA_PREPARATION.md     # Report content, concepts & 30 viva questions
├── instance/
│   └── exam_system.db      # Auto-generated SQLite database
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── student_register.html
│   ├── student_login.html
│   ├── admin_login.html
│   ├── admin_layout.html
│   ├── admin_dashboard.html
│   ├── student_dashboard.html
│   ├── manage_exams.html
│   ├── add_exam.html
│   ├── manage_questions.html
│   ├── manage_students.html
│   ├── admin_results.html
│   ├── exam_instructions.html
│   ├── take_exam.html
│   ├── result.html
│   ├── result_history.html
│   └── error.html
└── static/
    ├── css/style.css       # Navy Blue / White / Sky Blue custom theme
    ├── js/script.js        # Exam engine, timer, auto-save & UI interactions
    └── images/logo.svg     # SecureExam vector shield logo
```

---

## Windows 11 Installation & Execution

Open **Command Prompt** or **PowerShell** inside the project folder and run:

```powershell
# 1. Create a virtual environment
python -m venv venv

# 2. Activate the virtual environment
venv\Scripts\activate

# 3. Install required packages
pip install -r requirements.txt

# 4. Run the Flask application
python app.py
```

Then open your browser and visit:

```text
http://127.0.0.1:5000
```

### Database Initialization
You do **not** need to run any separate SQL script. Calling `python app.py` automatically runs `init_db()` which:
1. Creates `instance/exam_system.db` if it doesn't exist.
2. Creates all 5 relational tables with constraints and foreign keys.
3. Seeds the default Admin account and 3 sample CS examinations (30 MCQs) if empty.

To reset the database cleanly during testing, stop the server, delete `instance/exam_system.db`, and run `python app.py` again.

---

## Complete Testing Checklist

1. **Admin Workflow:** Log in at `/admin/login` → inspect dashboard stats → create a new exam → add/edit/delete MCQ questions.
2. **Student Registration & Login:** Register at `/student/register` → log in → view available exams on dashboard.
3. **Exam Attempt:** Click *Start Examination* → accept instructions → select & change answers → navigate with Next/Previous and Question Grid → mark a question for review → reload page (verify answers & timer persist!) → submit exam with confirmation modal.
4. **Timer Expiry:** In an exam attempt (or a 1-minute exam), wait for timer to hit `00:00` → confirm automatic submission and `Auto-Submitted` status.
5. **Result History:** Open *My Results* → verify score breakdown and attempt history.
6. **Admin Monitoring:** Log in as Admin → view *Students* and *All Results* → filter by exam → open student score report.
7. **Security Checks:**
   - Wrong login credentials show error without leaking whether email exists.
   - Student visiting `/admin/dashboard` receives `403 Forbidden`.
   - Student visiting another student's `/result/<id>` receives `403 Forbidden`.
   - Re-submitting an already submitted exam is blocked.
   - Empty/invalid forms show clear server-side validation messages.
   - Restarting `python app.py` preserves all registered students, exams, and results.

---

## Going Public (Free Deployment + Google Indexing)

This project is pre-configured with `.gitignore`, `Procfile`, `render.yaml`, `gunicorn`, SEO meta tags, `/robots.txt`, and `/sitemap.xml`.

### Deploy Free on Render (Custom Domain Ready)
1. Push this folder to a **GitHub** repository (`.gitignore` excludes `venv/` and `instance/`).
2. Go to [render.com](https://render.com/) → **New** → **Blueprint** (or **Web Service**) → connect your repo.
3. Set **`DEFAULT_ADMIN_PASSWORD`** to a strong private password (`FLASK_SECRET_KEY` and `FLASK_COOKIE_SECURE=1` are pre-configured in `render.yaml`).
4. Click **Deploy**. Your app will be live at `https://arpit-secure-exam.onrender.com` (or your custom domain).

### Make It Appear on Google Search
1. Open [Google Search Console](https://search.google.com/search-console) (free).
2. Add your live URL, verify ownership, and submit `https://<your-domain>/sitemap.xml`.
3. Request indexing for the homepage (`/`).

