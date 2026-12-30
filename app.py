import os, secrets, sqlite3
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
DEPARTMENTS = ["BCA", "BBA", "B.Com", "B.Sc", "B.A"]
SEMESTERS = range(1, 9)
PER_PAGE = 8

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()

def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS students(id INTEGER PRIMARY KEY, usn TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL, department TEXT NOT NULL, semester INTEGER NOT NULL, email TEXT, phone TEXT);
    """)
    if not con.execute("SELECT 1 FROM users").fetchone():
        for u, p, r in [("admin", "admin123", "admin"), ("student", "student123", "student")]:
            con.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                        (u, generate_password_hash(p), r))
        names = ["Aarav", "Diya", "Rohan", "Sneha", "Kiran", "Pooja",
                 "Vikram", "Ananya", "Rahul", "Meera", "Arjun", "Nisha"]
        for i, n in enumerate(names):  # sample data
            con.execute("INSERT INTO students(usn,name,department,semester,email,phone) VALUES(?,?,?,?,?,?)",
                        (f"SAMPLE{i+1:03}", n, DEPARTMENTS[i % 5], i % 6 + 1, f"{n.lower()}@example.com", ""))
    con.commit()
    con.close()

def login_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*a, **k)
    return wrapper

def admin_required(f):
    @wraps(f)
    @login_required
    def wrapper(*a, **k):
        if session["role"] != "admin":
            abort(403)
        return f(*a, **k)
    return wrapper

@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)

@app.context_processor
def shared():
    return {"departments": DEPARTMENTS, "semesters": SEMESTERS}

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE username=?",
                           (request.form["username"].strip(),)).fetchone()
        if row and check_password_hash(row["password"], request.form["password"]):
            session.clear()
            session.update(user=row["username"], role=row["role"])
            return redirect(url_for("home"))
        flash("Incorrect username or password.", "danger")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/home")
@login_required
def home():
    return render_template("home.html")

@app.route("/dashboard")
@login_required
def dashboard():
    total = db().execute("SELECT COUNT(*) FROM students").fetchone()[0]
    dept = dict(db().execute("SELECT department, COUNT(*) FROM students GROUP BY department").fetchall())
    sem = dict(db().execute("SELECT semester, COUNT(*) FROM students GROUP BY semester").fetchall())
    return render_template("dashboard.html", total=total,
                           dept={d: dept.get(d, 0) for d in DEPARTMENTS},
                           sem={s: sem.get(s, 0) for s in SEMESTERS})

@app.route("/students")
@login_required
def view():
    f = {k: request.args.get(k, "").strip() for k in ("q", "department", "semester")}
    where, args = [], []
    if f["q"]:
        where.append("(name LIKE ? OR usn LIKE ?)")
        args += [f"%{f['q']}%"] * 2
    for col in ("department", "semester"):
        if f[col]:
            where.append(f"{col}=?")
            args.append(f[col])
    sql = " FROM students" + (" WHERE " + " AND ".join(where) if where else "")
    count = db().execute("SELECT COUNT(*)" + sql, args).fetchone()[0]
    pages = max(1, -(-count // PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = db().execute("SELECT *" + sql + " ORDER BY usn LIMIT ? OFFSET ?",
                        args + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return render_template("view.html", rows=rows, f=f, page=page, pages=pages, count=count)

def save(sid=None):
    d = {k: request.form.get(k, "").strip() for k in
         ("usn", "name", "department", "semester", "email", "phone")}
    d["usn"] = d["usn"].upper()
    if not (d["usn"] and d["name"] and d["department"] in DEPARTMENTS
            and d["semester"] in map(str, SEMESTERS)):
        flash("Enter the USN, name, department and semester.", "danger")
        return False
    try:
        if sid:
            db().execute("UPDATE students SET usn=?,name=?,department=?,semester=?,email=?,phone=? WHERE id=?",
                         (*d.values(), sid))
        else:
            db().execute("INSERT INTO students(usn,name,department,semester,email,phone) VALUES(?,?,?,?,?,?)",
                         tuple(d.values()))
        db().commit()
    except sqlite3.IntegrityError:
        flash("A student with this USN already exists.", "danger")
        return False
    flash("Student saved.", "success")
    return True

def get_student(sid):
    row = db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    if not row:
        abort(404)
    return dict(row)

@app.route("/add", methods=["GET", "POST"])
@admin_required
def add():
    if request.method == "POST" and save():
        return redirect(url_for("view"))
    return render_template("add.html", s=request.form)

@app.route("/update/<int:sid>", methods=["GET", "POST"])
@admin_required
def update(sid):
    s = get_student(sid)
    if request.method == "POST":
        if save(sid):
            return redirect(url_for("view"))
        s = request.form
    return render_template("update.html", s=s)

@app.route("/delete/<int:sid>", methods=["GET", "POST"])
@admin_required
def delete(sid):
    s = get_student(sid)
    if request.method == "POST":
        db().execute("DELETE FROM students WHERE id=?", (sid,))
        db().commit()
        flash("Student deleted.", "success")
        return redirect(url_for("view"))
    return render_template("delete.html", s=s)

init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")