"""Ghanshyam Physics - coaching management app (Flask + SQLite)."""
import os
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("GP_DATA_DIR", BASE / "data"))
DATA.mkdir(parents=True, exist_ok=True)
DB = DATA / "app.db"
IST = timezone(timedelta(hours=5, minutes=30))

LEVELS = [f"Class {n}" for n in range(6, 13)] + ["NEET", "JEE"]
BOARDS = ["CBSE", "ICSE", "ISC", "UP Board", "Competitive (NEET/JEE)"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, role TEXT NOT NULL CHECK(role IN('admin','teacher','student')),
  name TEXT NOT NULL, phone TEXT NOT NULL UNIQUE, password TEXT NOT NULL,
  level TEXT, board TEXT, parent TEXT, subject TEXT,
  status TEXT NOT NULL DEFAULT 'pending', created TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS one_admin ON users(role) WHERE role='admin';
CREATE TABLE IF NOT EXISTS batches(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, level TEXT NOT NULL, board TEXT NOT NULL,
  teacher_id INTEGER REFERENCES users(id), timing TEXT, fee INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS enrolments(
  batch_id INTEGER REFERENCES batches(id) ON DELETE CASCADE,
  student_id INTEGER REFERENCES users(id), PRIMARY KEY(batch_id, student_id));
CREATE TABLE IF NOT EXISTS live_classes(
  id INTEGER PRIMARY KEY, batch_id INTEGER REFERENCES batches(id) ON DELETE CASCADE,
  title TEXT NOT NULL, starts TEXT NOT NULL, minutes INTEGER NOT NULL, link TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS materials(
  id INTEGER PRIMARY KEY, batch_id INTEGER REFERENCES batches(id) ON DELETE CASCADE,
  title TEXT NOT NULL, link TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fees(
  id INTEGER PRIMARY KEY, student_id INTEGER REFERENCES users(id),
  title TEXT NOT NULL, amount INTEGER NOT NULL, due TEXT NOT NULL,
  paid_on TEXT, mode TEXT);
CREATE TABLE IF NOT EXISTS notices(
  id INTEGER PRIMARY KEY, body TEXT NOT NULL, created TEXT NOT NULL);
"""

app = Flask(__name__)


def secret_key():
    f = DATA / "secret.key"
    if not f.exists():
        f.write_text(secrets.token_hex(32))
    return f.read_text()


app.secret_key = secret_key()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=timedelta(days=14),
                  SESSION_COOKIE_SECURE=os.environ.get("GP_HTTPS") == "1")


def now():
    return datetime.now(IST).replace(tzinfo=None)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()


def q(sql, *a):
    return db().execute(sql, a).fetchall()


def one(sql, *a):
    return db().execute(sql, a).fetchone()


def run(sql, *a):
    cur = db().execute(sql, a)
    db().commit()
    return cur


def init_db():
    with sqlite3.connect(DB) as c:
        c.executescript(SCHEMA)
        if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            pw = os.environ.get("GP_ADMIN_PASSWORD") or secrets.token_urlsafe(9)
            c.execute("INSERT INTO users(role,name,phone,password,status,created)"
                      " VALUES('admin','Admin','admin',?,'active',?)",
                      (generate_password_hash(pw), now().isoformat()))
            (DATA / "admin_password.txt").write_text(
                f"Login: admin\nPassword: {pw}\nChange it after first login, then delete this file.\n")
            print(f"\n*** Admin created. Login: admin  Password: {pw} ***\n")


# ---------- form helpers ----------
def field(name, label=None, maxlen=200):
    v = request.form.get(name, "").strip()
    if not v or len(v) > maxlen:
        abort(400, f"Please fill in {label or name} correctly.")
    return v


def number(name, low=0, high=1_000_000):
    try:
        v = int(request.form.get(name, ""))
    except ValueError:
        abort(400, f"{name} must be a whole number.")
    if not low <= v <= high:
        abort(400, f"{name} is out of range.")
    return v


def web_link():
    v = field("link", "link", 500)
    if not v.lower().startswith(("https://", "http://")):
        abort(400, "Link must start with https://")
    return v


def date_value(name, fmt="%Y-%m-%d"):
    v = field(name)
    try:
        datetime.strptime(v, fmt)
    except ValueError:
        abort(400, f"{name} is not a valid date.")
    return v


# ---------- security ----------
@app.before_request
def load_user():
    g.user = None
    if "uid" in session:
        g.user = one("SELECT * FROM users WHERE id=? AND status='active'", session["uid"])
        # a password change or block ends older sessions
        if not g.user or session.get("pw") != g.user["password"][-16:]:
            session.clear()
            g.user = None
    if request.method == "POST":
        if not secrets.compare_digest(session.get("csrf", "x"), request.form.get("csrf", "")):
            abort(400, "Form expired. Go back, refresh and try again.")


@app.context_processor
def inject():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return dict(user=g.get("user"), csrf=session["csrf"], LEVELS=LEVELS, BOARDS=BOARDS)


def role(*roles):
    def deco(fn):
        @wraps(fn)
        def inner(*a, **k):
            if not g.user:
                return redirect(url_for("login"))
            if g.user["role"] not in roles:
                abort(403)
            return fn(*a, **k)
        return inner
    return deco


def my_batch(bid):
    """Batch the current admin or teacher is allowed to manage."""
    b = one("SELECT * FROM batches WHERE id=?", bid) or abort(404)
    if g.user["role"] != "admin" and b["teacher_id"] != g.user["id"]:
        abort(403)
    return b


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def error(e):
    return render_template("error.html", e=e), e.code


# ---------- auth ----------
FAILS = {}


@app.route("/")
def home():
    return redirect(url_for("dashboard" if g.user else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        phone = field("phone", "mobile number", 20)
        key = (request.remote_addr, phone)
        recent = [t for t in FAILS.get(key, []) if time.time() - t < 600]
        if len(recent) >= 5:
            flash("Too many wrong attempts. Wait 10 minutes.")
            return redirect(url_for("login"))
        u = one("SELECT * FROM users WHERE phone=?", phone)
        if not u or not check_password_hash(u["password"], request.form.get("password", "")):
            FAILS[key] = recent + [time.time()]
            flash("Wrong mobile number or password.")
        elif u["status"] != "active":
            flash("Your account is waiting for admin approval." if u["status"] == "pending"
                  else "Your account is blocked. Contact the admin.")
        else:
            session.clear()
            session.permanent = True
            session.update(uid=u["id"], pw=u["password"][-16:])
            FAILS.pop(key, None)
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))
    return render_template("login.html")


@app.route("/register/<kind>", methods=["GET", "POST"])
def register(kind):
    if kind not in ("student", "teacher"):
        abort(404)
    if request.method == "POST":
        name = field("name", "name", 80)
        phone = field("phone", "mobile number", 10)
        pw = request.form.get("password", "")
        if not (phone.isdigit() and len(phone) == 10):
            abort(400, "Enter a 10 digit mobile number.")
        if len(pw) < 8:
            abort(400, "Password must be at least 8 characters.")
        level = board = parent = subject = None
        if kind == "student":
            level, board = field("level"), field("board")
            parent = field("parent", "parent name", 80)
            if level not in LEVELS or board not in BOARDS:
                abort(400, "Choose a class and board from the list.")
        else:
            subject = field("subject", "subject", 80)
        try:
            run("INSERT INTO users(role,name,phone,password,level,board,parent,subject,created)"
                " VALUES(?,?,?,?,?,?,?,?,?)", kind, name, phone, generate_password_hash(pw),
                level, board, parent, subject, now().isoformat())
        except sqlite3.IntegrityError:
            flash("This mobile number is already registered.")
            return redirect(url_for("login"))
        flash("Registration received. You can log in after the admin approves it.")
        return redirect(url_for("login"))
    return render_template("register.html", kind=kind)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/password", methods=["GET", "POST"])
@role("admin", "teacher", "student")
def password():
    if request.method == "POST":
        new = request.form.get("new", "")
        if not check_password_hash(g.user["password"], request.form.get("old", "")):
            flash("Current password is wrong.")
        elif len(new) < 8:
            flash("New password must be at least 8 characters.")
        else:
            h = generate_password_hash(new)
            run("UPDATE users SET password=? WHERE id=?", h, g.user["id"])
            session["pw"] = h[-16:]
            flash("Password changed.")
            return redirect(url_for("dashboard"))
    return render_template("password.html")


# ---------- dashboards ----------
def upcoming(where="1=1", *a):
    rows = q("SELECT l.*, b.name batch FROM live_classes l JOIN batches b ON b.id=l.batch_id"
             f" WHERE {where} ORDER BY l.starts", *a)
    out = []
    for r in rows:
        start = datetime.fromisoformat(r["starts"])
        end = start + timedelta(minutes=r["minutes"])
        if end >= now():
            out.append(dict(r, when=start.strftime("%a %d %b, %I:%M %p"),
                            open=now() >= start - timedelta(minutes=10)))
    return out


BATCH_SQL = ("SELECT b.*, u.name teacher, (SELECT COUNT(*) FROM enrolments e WHERE e.batch_id=b.id) n"
             " FROM batches b LEFT JOIN users u ON u.id=b.teacher_id")


@app.route("/dashboard")
@role("admin", "teacher", "student")
def dashboard():
    u = g.user
    notices = q("SELECT * FROM notices ORDER BY id DESC LIMIT 10")
    if u["role"] == "student":
        mine = "b.id IN (SELECT batch_id FROM enrolments WHERE student_id=?)"
        fees = q("SELECT * FROM fees WHERE student_id=? ORDER BY paid_on IS NOT NULL, due", u["id"])
        return render_template(
            "student.html", notices=notices, fees=fees,
            due=sum(f["amount"] for f in fees if not f["paid_on"]),
            today=now().date().isoformat(), live=upcoming(mine, u["id"]),
            batches=q(f"{BATCH_SQL} WHERE {mine}", u["id"]),
            materials=q("SELECT m.*, b.name batch FROM materials m JOIN batches b ON b.id=m.batch_id"
                        f" WHERE {mine} ORDER BY m.id DESC", u["id"]))
    if u["role"] == "teacher":
        return render_template("teacher.html", notices=notices,
                               batches=q(f"{BATCH_SQL} WHERE b.teacher_id=?", u["id"]),
                               live=upcoming("b.teacher_id=?", u["id"]))
    stats = one("SELECT (SELECT COUNT(*) FROM users WHERE role='student' AND status='active') students,"
                "(SELECT COUNT(*) FROM users WHERE role='teacher' AND status='active') teachers,"
                "(SELECT COALESCE(SUM(amount),0) FROM fees WHERE paid_on IS NOT NULL) collected,"
                "(SELECT COALESCE(SUM(amount),0) FROM fees WHERE paid_on IS NULL) pending")
    return render_template(
        "admin.html", notices=notices, stats=stats, live=upcoming(),
        pending=q("SELECT * FROM users WHERE status='pending' ORDER BY id"),
        batches=q(f"{BATCH_SQL} ORDER BY b.level, b.name"),
        teachers=q("SELECT * FROM users WHERE role='teacher' AND status='active' ORDER BY name"))


# ---------- admin ----------
@app.post("/admin/user/<int:uid>/<action>")
@role("admin")
def user_action(uid, action):
    u = one("SELECT * FROM users WHERE id=? AND role!='admin'", uid) or abort(404)
    if action in ("approve", "block"):
        run("UPDATE users SET status=? WHERE id=?",
            "active" if action == "approve" else "blocked", uid)
        flash(f"{u['name']}: {'approved' if action == 'approve' else 'blocked'}.")
    elif action == "reject" and u["status"] == "pending":
        run("DELETE FROM users WHERE id=?", uid)
        flash("Registration rejected.")
    elif action == "reset":
        pw = secrets.token_urlsafe(7)
        run("UPDATE users SET password=? WHERE id=?", generate_password_hash(pw), uid)
        flash(f"New password for {u['name']}: {pw}  (shown only once)")
    else:
        abort(404)
    return redirect(request.form.get("back") if request.form.get("back") == "/admin/users"
                    else url_for("dashboard"))


@app.route("/admin/users")
@role("admin")
def users():
    s = request.args.get("s", "").strip()
    like = f"%{s}%"
    return render_template("users.html", s=s, users=q(
        "SELECT * FROM users WHERE role!='admin' AND (name LIKE ? OR phone LIKE ? OR level LIKE ?)"
        " ORDER BY role, level, name", like, like, like))


@app.post("/admin/batch")
@role("admin")
def add_batch():
    level, board = field("level"), field("board")
    if level not in LEVELS or board not in BOARDS:
        abort(400, "Choose a class and board from the list.")
    t = one("SELECT id FROM users WHERE id=? AND role='teacher' AND status='active'",
            request.form.get("teacher_id"))
    run("INSERT INTO batches(name,level,board,teacher_id,timing,fee) VALUES(?,?,?,?,?,?)",
        field("name", "batch name", 80), level, board, t["id"] if t else None,
        request.form.get("timing", "").strip()[:100], number("fee"))
    flash("Batch created.")
    return redirect(url_for("dashboard"))


@app.post("/admin/notice")
@role("admin")
def add_notice():
    run("INSERT INTO notices(body,created) VALUES(?,?)", field("body", "notice", 500),
        now().strftime("%d %b %Y"))
    return redirect(url_for("dashboard"))


@app.post("/admin/notice/<int:nid>/delete")
@role("admin")
def del_notice(nid):
    run("DELETE FROM notices WHERE id=?", nid)
    return redirect(url_for("dashboard"))


@app.route("/admin/fees", methods=["GET", "POST"])
@role("admin")
def fees():
    if request.method == "POST":
        title, amount, due = field("title", "title", 80), number("amount", 1), date_value("due")
        kind, _, ident = field("target").partition(":")
        if kind == "batch":
            ids = [r["student_id"] for r in q("SELECT student_id FROM enrolments WHERE batch_id=?", ident)]
        else:
            ids = [r["id"] for r in q("SELECT id FROM users WHERE id=? AND role='student'", ident)]
        added = 0
        for sid in ids:
            if not one("SELECT 1 FROM fees WHERE student_id=? AND title=? AND due=?", sid, title, due):
                run("INSERT INTO fees(student_id,title,amount,due) VALUES(?,?,?,?)", sid, title, amount, due)
                added += 1
        flash(f"Fee added for {added} student(s).")
        return redirect(url_for("fees"))
    return render_template(
        "fees.html", batches=q("SELECT * FROM batches ORDER BY name"),
        students=q("SELECT * FROM users WHERE role='student' AND status='active' ORDER BY name"),
        fees=q("SELECT f.*, u.name, u.phone, u.level FROM fees f JOIN users u ON u.id=f.student_id"
               " ORDER BY f.paid_on IS NOT NULL, f.due"))


@app.post("/admin/fees/<int:fid>/<action>")
@role("admin")
def fee_action(fid, action):
    if action == "paid":
        mode = field("mode")
        if mode not in ("Cash", "UPI", "Bank transfer"):
            abort(400)
        run("UPDATE fees SET paid_on=?, mode=? WHERE id=? AND paid_on IS NULL",
            now().date().isoformat(), mode, fid)
    elif action == "delete":
        run("DELETE FROM fees WHERE id=? AND paid_on IS NULL", fid)
    else:
        abort(404)
    return redirect(url_for("fees"))


@app.route("/receipt/<int:fid>")
@role("admin", "student")
def receipt(fid):
    f = one("SELECT f.*, u.name, u.phone, u.level FROM fees f JOIN users u ON u.id=f.student_id"
            " WHERE f.id=? AND f.paid_on IS NOT NULL", fid) or abort(404)
    if g.user["role"] == "student" and f["student_id"] != g.user["id"]:
        abort(403)
    return render_template("receipt.html", f=f)


# ---------- batch (admin + its teacher) ----------
@app.route("/batch/<int:bid>")
@role("admin", "teacher")
def batch(bid):
    b = my_batch(bid)
    return render_template(
        "batch.html", b=b, live=upcoming("l.batch_id=?", bid),
        materials=q("SELECT * FROM materials WHERE batch_id=? ORDER BY id DESC", bid),
        students=q("SELECT u.* FROM users u JOIN enrolments e ON e.student_id=u.id"
                   " WHERE e.batch_id=? ORDER BY u.name", bid),
        others=q("SELECT * FROM users WHERE role='student' AND status='active' AND id NOT IN"
                 " (SELECT student_id FROM enrolments WHERE batch_id=?) ORDER BY level, name", bid),
        teachers=q("SELECT * FROM users WHERE role='teacher' AND status='active'"))


@app.post("/batch/<int:bid>/<action>")
@role("admin", "teacher")
def batch_action(bid, action):
    my_batch(bid)
    admin = g.user["role"] == "admin"
    if action == "live":
        starts = date_value("starts", "%Y-%m-%dT%H:%M")
        run("INSERT INTO live_classes(batch_id,title,starts,minutes,link) VALUES(?,?,?,?,?)",
            bid, field("title", "topic", 100), starts, number("minutes", 10, 300), web_link())
        flash("Live class scheduled.")
    elif action == "material":
        run("INSERT INTO materials(batch_id,title,link,created) VALUES(?,?,?,?)",
            bid, field("title", "title", 100), web_link(), now().date().isoformat())
        flash("Study material added.")
    elif action == "delete-live":
        run("DELETE FROM live_classes WHERE id=? AND batch_id=?", number("id"), bid)
    elif action == "delete-material":
        run("DELETE FROM materials WHERE id=? AND batch_id=?", number("id"), bid)
    elif action == "enrol" and admin:
        for sid in request.form.getlist("students"):
            if one("SELECT 1 FROM users WHERE id=? AND role='student' AND status='active'", sid):
                run("INSERT OR IGNORE INTO enrolments VALUES(?,?)", bid, sid)
    elif action == "remove" and admin:
        run("DELETE FROM enrolments WHERE batch_id=? AND student_id=?", bid, number("id"))
    elif action == "teacher" and admin:
        t = one("SELECT id FROM users WHERE id=? AND role='teacher' AND status='active'",
                request.form.get("teacher_id"))
        run("UPDATE batches SET teacher_id=? WHERE id=?", t["id"] if t else None, bid)
    elif action == "delete" and admin:
        run("DELETE FROM batches WHERE id=?", bid)
        return redirect(url_for("dashboard"))
    else:
        abort(403)
    return redirect(url_for("batch", bid=bid))


init_db()

if __name__ == "__main__":
    from waitress import serve
    port = int(os.environ.get("PORT", 5000))
    print(f"Ghanshyam Physics running: http://localhost:{port}")
    serve(app, host="0.0.0.0", port=port)
