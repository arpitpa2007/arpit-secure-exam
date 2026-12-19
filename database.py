import os
import sqlite3
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash
from config import Config


def utc_now_iso():
    """Return current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_db_connection():
    """Create a SQLite connection with dictionary-like row access and FK checks."""
    os.makedirs(Config.INSTANCE_DIR, exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db():
    """Create database tables if they do not exist and seed initial data."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'student')),
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS exams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            duration INTEGER NOT NULL CHECK(duration > 0),
            total_marks INTEGER NOT NULL CHECK(total_marks > 0),
            pass_percentage REAL NOT NULL DEFAULT 40.0 CHECK(pass_percentage >= 0 AND pass_percentage <= 100),
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'inactive')),
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS questions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            exam_id INTEGER NOT NULL,
            question_text TEXT NOT NULL,
            option_a TEXT NOT NULL,
            option_b TEXT NOT NULL,
            option_c TEXT NOT NULL,
            option_d TEXT NOT NULL,
            correct_answer TEXT NOT NULL CHECK(correct_answer IN ('A', 'B', 'C', 'D')),
            marks INTEGER NOT NULL DEFAULT 1 CHECK(marks > 0),
            FOREIGN KEY (exam_id) REFERENCES exams (id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS exam_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            exam_id INTEGER NOT NULL,
            start_time TEXT NOT NULL,
            end_time TEXT,
            score REAL NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'in_progress' CHECK(status IN ('in_progress', 'submitted', 'expired')),
            question_order TEXT NOT NULL DEFAULT '[]',
            marked_review TEXT NOT NULL DEFAULT '[]',
            FOREIGN KEY (student_id) REFERENCES users (id) ON DELETE CASCADE,
            FOREIGN KEY (exam_id) REFERENCES exams (id) ON DELETE CASCADE,
            UNIQUE(student_id, exam_id)
        );

        CREATE TABLE IF NOT EXISTS student_answers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attempt_id INTEGER NOT NULL,
            question_id INTEGER NOT NULL,
            selected_answer TEXT CHECK(selected_answer IN ('A', 'B', 'C', 'D') OR selected_answer IS NULL),
            FOREIGN KEY (attempt_id) REFERENCES exam_attempts (id) ON DELETE CASCADE,
            FOREIGN KEY (question_id) REFERENCES questions (id) ON DELETE CASCADE,
            UNIQUE(attempt_id, question_id)
        );
        """
    )

    conn.commit()
    _seed_initial_data(conn)
    conn.close()


def _seed_initial_data(conn):
    """Seed default admin account and sample CS examinations if missing."""
    cursor = conn.cursor()

    # 1. Seed default Admin account (never overwrite if already present)
    existing_admin = cursor.execute(
        "SELECT id FROM users WHERE email = ?",
        (Config.DEFAULT_ADMIN_EMAIL.lower(),),
    ).fetchone()

    if not existing_admin:
        cursor.execute(
            """
            INSERT INTO users (name, email, password_hash, role, created_at)
            VALUES (?, ?, ?, 'admin', ?)
            """,
            (
                Config.DEFAULT_ADMIN_NAME,
                Config.DEFAULT_ADMIN_EMAIL.lower(),
                generate_password_hash(Config.DEFAULT_ADMIN_PASSWORD),
                utc_now_iso(),
            ),
        )

    # 2. Seed sample exams only when exams table is empty
    exam_count = cursor.execute("SELECT COUNT(*) FROM exams").fetchone()[0]
    if exam_count > 0:
        conn.commit()
        return

    sample_exams = [
        {
            "title": "Python Programming Fundamentals",
            "description": "Assess your core knowledge of Python syntax, data structures, functions, OOP concepts, and exception handling.",
            "duration": 15,
            "total_marks": 10,
            "pass_percentage": 40.0,
            "status": "active",
            "questions": [
                (
                    "Which of the following data types in Python is immutable?",
                    "List",
                    "Dictionary",
                    "Tuple",
                    "Set",
                    "C",
                    1,
                ),
                (
                    "What is the output of `len({1, 2, 2, 3, 4, 4})` in Python?",
                    "6",
                    "4",
                    "5",
                    "Error",
                    "B",
                    1,
                ),
                (
                    "Which keyword is used to handle exceptions in Python?",
                    "catch",
                    "except",
                    "handle",
                    "error",
                    "B",
                    1,
                ),
                (
                    "What does the `//` operator do in Python 3?",
                    "Exponentiation",
                    "Modulo division",
                    "Floor division",
                    "Bitwise AND",
                    "C",
                    1,
                ),
                (
                    "Which built-in function returns an iterator of tuples containing index and value?",
                    "zip()",
                    "map()",
                    "enumerate()",
                    "range()",
                    "C",
                    1,
                ),
                (
                    "In Python OOP, which method is called automatically when a new object is created?",
                    "__start__",
                    "__newobj__",
                    "__create__",
                    "__init__",
                    "D",
                    1,
                ),
                (
                    "What is the time complexity of looking up a key in a Python dictionary on average?",
                    "O(1)",
                    "O(log n)",
                    "O(n)",
                    "O(n log n)",
                    "A",
                    1,
                ),
                (
                    "Which statement is used to exit a loop immediately in Python?",
                    "stop",
                    "continue",
                    "break",
                    "pass",
                    "C",
                    1,
                ),
                (
                    "What does `list('abc')` return in Python?",
                    "['abc']",
                    "['a', 'b', 'c']",
                    "('a', 'b', 'c')",
                    "SyntaxError",
                    "B",
                    1,
                ),
                (
                    "Which keyword defines an anonymous single-expression function in Python?",
                    "def",
                    "inline",
                    "func",
                    "lambda",
                    "D",
                    1,
                ),
            ],
        },
        {
            "title": "DBMS & Operating Systems",
            "description": "Core B.Tech CSE concepts covering relational databases, SQL, normalization, ACID properties, CPU scheduling, and deadlocks.",
            "duration": 15,
            "total_marks": 20,
            "pass_percentage": 40.0,
            "status": "active",
            "questions": [
                (
                    "Which property of ACID ensures that a transaction executes completely or not at all?",
                    "Atomicity",
                    "Consistency",
                    "Isolation",
                    "Durability",
                    "A",
                    2,
                ),
                (
                    "Which normal form eliminates transitive dependency of non-prime attributes on a candidate key?",
                    "1NF",
                    "2NF",
                    "3NF",
                    "5NF",
                    "C",
                    2,
                ),
                (
                    "Which SQL constraint uniquely identifies each record in a table and disallows NULL values?",
                    "FOREIGN KEY",
                    "PRIMARY KEY",
                    "DEFAULT",
                    "CHECK",
                    "B",
                    2,
                ),
                (
                    "Which SQL clause is used to filter groups created by GROUP BY?",
                    "WHERE",
                    "ORDER BY",
                    "HAVING",
                    "DISTINCT",
                    "C",
                    2,
                ),
                (
                    "What does SQL stand for?",
                    "Structured Query Language",
                    "Sequential Question Logic",
                    "System Query Library",
                    "Standard Queue Language",
                    "A",
                    2,
                ),
                (
                    "Which of the following is NOT one of the four Coffman conditions for deadlock?",
                    "Mutual Exclusion",
                    "Hold and Wait",
                    "Preemption",
                    "Circular Wait",
                    "C",
                    2,
                ),
                (
                    "Which CPU scheduling algorithm uses a fixed time quantum?",
                    "First-Come First-Served",
                    "Shortest Job First",
                    "Round Robin",
                    "Priority Scheduling",
                    "C",
                    2,
                ),
                (
                    "In Operating Systems, thrashing occurs when a system spends most of its time doing what?",
                    "Executing user instructions",
                    "Swapping pages between RAM and disk",
                    "Handling network interrupts",
                    "Compiling source code",
                    "B",
                    2,
                ),
                (
                    "Which data structure is primarily used by the OS to implement LRU page replacement cleanly?",
                    "Binary Heap",
                    "Doubly Linked List with Hash Map",
                    "Circular Queue",
                    "Adjacency Matrix",
                    "B",
                    2,
                ),
                (
                    "What is the primary purpose of a foreign key in a relational database?",
                    "Encrypt column data",
                    "Speed up sorting",
                    "Enforce referential integrity between tables",
                    "Store duplicate rows",
                    "C",
                    2,
                ),
            ],
        },
        {
            "title": "Computer Networks & Data Structures",
            "description": "Test your fundamentals on the OSI model, TCP/UDP protocols, HTTP status codes, stacks, queues, trees, and sorting algorithms.",
            "duration": 15,
            "total_marks": 10,
            "pass_percentage": 40.0,
            "status": "active",
            "questions": [
                (
                    "Which layer of the OSI model is responsible for logical addressing and routing?",
                    "Data Link Layer",
                    "Network Layer",
                    "Transport Layer",
                    "Session Layer",
                    "B",
                    1,
                ),
                (
                    "Which transport layer protocol is connection-oriented and guarantees reliable delivery?",
                    "UDP",
                    "ICMP",
                    "TCP",
                    "ARP",
                    "C",
                    1,
                ),
                (
                    "What is the default port number used by HTTPS?",
                    "21",
                    "80",
                    "443",
                    "8080",
                    "C",
                    1,
                ),
                (
                    "Which HTTP status code indicates that access to a resource is forbidden?",
                    "200",
                    "301",
                    "403",
                    "404",
                    "C",
                    1,
                ),
                (
                    "Which protocol translates human-readable domain names into IP addresses?",
                    "DNS",
                    "DHCP",
                    "FTP",
                    "SMTP",
                    "A",
                    1,
                ),
                (
                    "Which data structure follows the LIFO (Last In, First Out) principle?",
                    "Queue",
                    "Stack",
                    "Linked List",
                    "Graph",
                    "B",
                    1,
                ),
                (
                    "What is the worst-case time complexity of Binary Search on a sorted array of n elements?",
                    "O(1)",
                    "O(log n)",
                    "O(n)",
                    "O(n^2)",
                    "B",
                    1,
                ),
                (
                    "Which tree traversal visits nodes in the order Left, Root, Right?",
                    "Preorder",
                    "Inorder",
                    "Postorder",
                    "Level-order",
                    "B",
                    1,
                ),
                (
                    "Which data structure is used to perform Breadth-First Search (BFS) on a graph?",
                    "Stack",
                    "Queue",
                    "Binary Search Tree",
                    "Trie",
                    "B",
                    1,
                ),
                (
                    "Which sorting algorithm has the best average-case time complexity of O(n log n) and is stable?",
                    "Quick Sort",
                    "Selection Sort",
                    "Bubble Sort",
                    "Merge Sort",
                    "D",
                    1,
                ),
            ],
        },
    ]

    now = utc_now_iso()
    for exam in sample_exams:
        cursor.execute(
            """
            INSERT INTO exams (title, description, duration, total_marks, pass_percentage, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                exam["title"],
                exam["description"],
                exam["duration"],
                exam["total_marks"],
                exam["pass_percentage"],
                exam["status"],
                now,
            ),
        )
        exam_id = cursor.lastrowid
        cursor.executemany(
            """
            INSERT INTO questions
                (exam_id, question_text, option_a, option_b, option_c, option_d, correct_answer, marks)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [(exam_id, *q) for q in exam["questions"]],
        )

    conn.commit()
