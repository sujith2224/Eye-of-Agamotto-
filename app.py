import csv, io, json, os, re, sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from flask import Flask, Response, abort, g, jsonify, request, session
import engine
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).parent
STATUSES = ("New", "Reviewed", "Escalated", "Dismissed")
SCHEMA = """
CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY, domain TEXT UNIQUE, label TEXT, criticality INTEGER);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, key TEXT UNIQUE, title TEXT, details TEXT, kind TEXT,
 domains TEXT, urls TEXT, synthetic INTEGER, status TEXT DEFAULT 'New', note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sightings(finding_id INTEGER, source TEXT, reference TEXT, confidence TEXT, seen_at TEXT,
 received_at TEXT, synthetic INTEGER, UNIQUE(finding_id, source, reference));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at TEXT, action TEXT);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('Manager','Analyst')), created_at TEXT NOT NULL);
"""

def create_app(db_path=None):
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = 1_000_000
    secret_file = ROOT / ".secret_key"
    if os.environ.get("EOA_SECRET_KEY"):
        secret_key = os.environ["EOA_SECRET_KEY"]
    else:
        if not secret_file.exists():
            secret_file.write_text(os.urandom(32).hex(), encoding="utf-8")
        secret_key = secret_file.read_text(encoding="utf-8").strip()
    app.config["SECRET_KEY"] = secret_key
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    path = db_path or os.environ.get("EOA_DB", str(ROOT / "eoa.db"))
    with sqlite3.connect(path) as con:
        con.executescript(SCHEMA)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(path)
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close(_):
        if "db" in g:
            g.db.close()

    def login_required(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                return jsonify(error="Please sign in first"), 401
            return fn(*args, **kwargs)
        return wrapped

    def manager_required(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if session.get("role") != "Manager":
                return jsonify(error="Manager access required"), 403
            return fn(*args, **kwargs)
        return wrapped

    def now():
        return datetime.now(timezone.utc).isoformat()

    def log(action):
        db().execute("INSERT INTO audit(at, action) VALUES(?,?)", (now(), action))

    def rows(sql, *args):
        return [dict(r) for r in db().execute(sql, args)]

    def body():
        data = request.get_json(silent=True)
        if data is None:
            abort(400, "Send a JSON body")
        return data

    @app.before_request
    def local_only():
        if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
            abort(403)

    @app.errorhandler(400)
    def bad(e):
        return jsonify(error=e.description), 400

    def findings():
        assets = rows("SELECT * FROM assets")
        seen = {}
        for s in rows("SELECT * FROM sightings ORDER BY seen_at"):
            seen.setdefault(s["finding_id"], []).append(s)
        out, unmatched = [], 0
        for f in rows("SELECT * FROM findings"):
            f["domains"], f["urls"] = json.loads(f["domains"]), json.loads(f["urls"])
            asset, ev = engine.match(f["domains"], assets), seen.get(f["id"], [])
            if not asset or not ev:
                unmatched += 1
                continue
            conf = max((e["confidence"] for e in ev), key=engine.CONFIDENCE.get)
            total, priority, parts = engine.score(asset["criticality"], conf, ev[-1]["seen_at"], len(ev))
            f.update(asset=asset["domain"], score=total, priority=priority, breakdown=parts, evidence=ev,
                     first_seen=ev[0]["seen_at"], last_seen=ev[-1]["seen_at"])
            out.append(f)
        return sorted(out, key=lambda f: -f["score"]), unmatched

    def ingest(records):
        if not isinstance(records, list) or len(records) > 500:
            abort(400, "Provide a list of up to 500 records")
        result = dict(created=0, duplicates=0, rejected=[])
        for i, raw in enumerate(records):
            try:
                r = engine.normalize(raw)
            except ValueError as e:
                result["rejected"].append(f"Record {i + 1}: {e}")
                continue
            old = db().execute("SELECT id FROM findings WHERE key=?", (r["key"],)).fetchone()
            if old:
                fid = old["id"]
                result["duplicates"] += 1
                if not r["synthetic"]:
                    db().execute("UPDATE findings SET synthetic=0 WHERE id=?", (fid,))
            else:
                fid = db().execute("INSERT INTO findings(key,title,details,kind,domains,urls,synthetic) VALUES(?,?,?,?,?,?,?)",
                    (r["key"], r["title"], r["details"], r["kind"], json.dumps(r["domains"]), json.dumps(r["urls"]), r["synthetic"])).lastrowid
                result["created"] += 1
            db().execute("INSERT OR IGNORE INTO sightings VALUES(?,?,?,?,?,?,?)",
                (fid, r["source"], r["reference"], r["confidence"], r["seen_at"], now(), r["synthetic"]))
        log(f"Import: {result['created']} new, {result['duplicates']} duplicate, {len(result['rejected'])} rejected")
        db().commit()
        return result

    @app.get("/api/auth/status")
    def auth_status():
        count = db().execute("SELECT COUNT(*) FROM users").fetchone()[0]
        return jsonify(needs_setup=(count == 0), authenticated=bool(session.get("user_id")),
                       username=session.get("username"), role=session.get("role"))

    @app.post("/api/auth/setup")
    def auth_setup():
        d = body(); username = str(d.get("username", "")).strip(); password = str(d.get("password", ""))
        if len(username) < 3 or len(username) > 60 or len(password) < 10:
            abort(400, "Username must be 3–60 characters and password at least 10 characters")
        if db().execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            abort(403, "Initial setup is already complete")
        cur = db().execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                           (username, generate_password_hash(password), "Manager", now()))
        db().commit(); session.clear(); session["user_id"] = cur.lastrowid
        session["username"] = username; session["role"] = "Manager"
        return jsonify(ok=True, role="Manager")

    @app.post("/api/auth/login")
    def auth_login():
        d = body(); username = str(d.get("username", "")).strip(); password = str(d.get("password", ""))
        user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            abort(401, "Invalid username or password")
        session.clear(); session["user_id"] = user["id"]; session["username"] = user["username"]; session["role"] = user["role"]
        return jsonify(ok=True, role=user["role"])

    @app.post("/api/auth/logout")
    def auth_logout():
        session.clear(); return jsonify(ok=True)

    @app.post("/api/users")
    @manager_required
    def create_user():
        d = body(); username = str(d.get("username", "")).strip(); password = str(d.get("password", ""))
        role = str(d.get("role", "Analyst"))
        if role != "Analyst": abort(400, "Only Analyst accounts can be created here")
        if len(username) < 3 or len(username) > 60 or len(password) < 10:
            abort(400, "Username must be 3–60 characters and password at least 10 characters")
        try:
            db().execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                         (username, generate_password_hash(password), role, now()))
            log(f"Manager created Analyst account: {username}"); db().commit()
        except sqlite3.IntegrityError:
            abort(400, "That username already exists")
        return jsonify(ok=True)

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/data")
    @login_required
    def data():
        items, unmatched = findings()
        return jsonify(findings=items, unmatched=unmatched, assets=rows("SELECT * FROM assets ORDER BY domain"),
            sources=rows("SELECT source, synthetic, COUNT(*) records, MAX(received_at) last_received FROM sightings GROUP BY source, synthetic"),
            audit=rows("SELECT at, action FROM audit ORDER BY id DESC LIMIT 50"))

    @app.post("/api/ingest")
    @login_required
    def api_ingest():
        return jsonify(ingest(body()))

    @app.post("/api/demo")
    @login_required
    def demo():
        demo_data = json.loads((ROOT / "data" / "demo.json").read_text())
        for a in demo_data["assets"]:
            db().execute("INSERT OR IGNORE INTO assets(domain,label,criticality) VALUES(?,?,?)", a)
        for r in demo_data["records"]:
            r["seen_at"] = (datetime.now(timezone.utc) - timedelta(days=r.pop("days_ago"))).date().isoformat()
            r["synthetic"] = True
        return jsonify(ingest(demo_data["records"]))

    @app.post("/api/assets")
    @login_required
    def add_asset():
        d = body()
        domain = str(d.get("domain", "")).strip().lower()
        crit = d.get("criticality")
        if not engine.DOMAIN.fullmatch(domain) or crit not in (1, 2, 3, 4, 5):
            abort(400, "Enter a valid domain and criticality from 1 to 5")
        try:
            db().execute("INSERT INTO assets(domain,label,criticality) VALUES(?,?,?)", (domain, str(d.get("label", ""))[:80], crit))
        except sqlite3.IntegrityError:
            abort(400, "That domain is already on the watchlist")
        log(f"Asset added: {domain}")
        db().commit()
        return jsonify(ok=True)

    @app.delete("/api/assets/<int:aid>")
    @login_required
    def delete_asset(aid):
        db().execute("DELETE FROM assets WHERE id=?", (aid,))
        log(f"Asset {aid} removed")
        db().commit()
        return jsonify(ok=True)

    @app.post("/api/findings/<int:fid>/review")
    @login_required
    def review(fid):
        d = body()
        status, note = d.get("status"), engine.redact(str(d.get("note", "")).strip())[:500]
        if status not in STATUSES:
            abort(400, "Unknown status")
        if status == "Escalated" and not note:
            abort(400, "Add an analyst note before escalating")
        if not db().execute("UPDATE findings SET status=?, note=? WHERE id=?", (status, note, fid)).rowcount:
            abort(404)
        log(f"Finding {fid} marked {status}")
        db().commit()
        return jsonify(ok=True)

    @app.get("/api/report.csv")
    @login_required
    def report():
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["id", "title", "asset", "priority", "score", "status", "first_seen", "last_seen", "evidence", "data"])
        safe = lambda v: "'" + v if isinstance(v, str) and re.match(r"\s*[=+\-@]", v) else v
        for f in findings()[0]:
            ev = "; ".join(f"{e['source']}: {e['reference']}" for e in f["evidence"])
            w.writerow([safe(v) for v in (f["id"], f["title"], f["asset"], f["priority"], f["score"], f["status"],
                        f["first_seen"], f["last_seen"], ev, "Synthetic" if f["synthetic"] else "Feed")])
        return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=findings.csv"})

    return app

if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000)
