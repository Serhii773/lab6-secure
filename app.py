import base64
import functools
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from email.message import EmailMessage

import click
import pyotp
import qrcode
import qrcode.image.svg
from dotenv import load_dotenv
from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)

import captcha
from security import hash_password, password_errors, verify_password

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def env_int(name, default):
    return int(os.environ.get(name, default))


def load_secret_key():
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = os.path.join(BASE_DIR, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    DATABASE=os.path.join(BASE_DIR, os.environ.get("DATABASE", "accounts.db")),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=env_int("SESSION_MINUTES", 30)),
)

BASE_URL = os.environ.get("BASE_URL", "http://localhost:5000").rstrip("/")

# Захист від brute force
MAX_FAILED_ATTEMPTS = env_int("MAX_FAILED_ATTEMPTS", 5)     # невдалих спроб до блокування
LOCKOUT_MINUTES = env_int("LOCKOUT_MINUTES", 15)            # тривалість тимчасового блокування
IP_MAX_FAILED = env_int("IP_MAX_FAILED", 20)                # невдалих спроб з однієї IP ...
IP_WINDOW_MINUTES = env_int("IP_WINDOW_MINUTES", 15)        # ... за цей проміжок часу
SHOW_REMAINING_ATTEMPTS = os.environ.get("SHOW_REMAINING_ATTEMPTS", "1") == "1"

# Терміни дії токенів
ACTIVATION_TTL = env_int("ACTIVATION_TTL_MINUTES", 24 * 60) * 60
RESET_TTL = env_int("RESET_TTL_MINUTES", 30) * 60
CAPTCHA_TTL = 5 * 60
PENDING_2FA_TTL = 5 * 60
EMAIL_RESEND_COOLDOWN = 60

# Пошта
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = env_int("SMTP_PORT", 587)
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER or "noreply@secureaccounts.local")
SMTP_SSL = os.environ.get("SMTP_SSL", "0") == "1"
DEV_MAILBOX = os.environ.get("DEV_MAILBOX", "1" if not SMTP_HOST else "0") == "1"

# OpenID Connect
OIDC_NAME = os.environ.get("OIDC_NAME", "Google")
OIDC_PROVIDER = os.environ.get("OIDC_PROVIDER", "google")
OIDC_DISCOVERY_URL = os.environ.get(
    "OIDC_DISCOVERY_URL", "https://accounts.google.com/.well-known/openid-configuration")
OIDC_CLIENT_ID = os.environ.get("OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = os.environ.get("OIDC_CLIENT_SECRET", "")
OIDC_ENABLED = bool(OIDC_CLIENT_ID and OIDC_CLIENT_SECRET)

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")

# ---------------------------------------------------------------- БД

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name            TEXT NOT NULL,
    password_hash   TEXT,
    role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    is_activated    INTEGER NOT NULL DEFAULT 0,
    is_blocked      INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    INTEGER NOT NULL DEFAULT 0,
    totp_secret     TEXT,
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    totp_last_step  INTEGER NOT NULL DEFAULT 0,
    oauth_provider  TEXT,
    oauth_sub       TEXT,
    pw_changed_at   INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    last_login_at   INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_users_oauth ON users(oauth_provider, oauth_sub);

CREATE TABLE IF NOT EXISTS tokens(
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL CHECK (purpose IN ('activate', 'reset')),
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS captchas(
    id          TEXT PRIMARY KEY,
    answer_mac  TEXT NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS login_log(
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    email       TEXT,
    ip          TEXT,
    user_agent  TEXT,
    method      TEXT,
    result      TEXT NOT NULL,
    detail      TEXT,
    ts          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_log_ts ON login_log(ts);
CREATE INDEX IF NOT EXISTS ix_log_ip ON login_log(ip, ts);

CREATE TABLE IF NOT EXISTS outbox(
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    to_addr  TEXT, subject TEXT, body TEXT, link TEXT, ts INTEGER
);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(app.config["DATABASE"]) as db:
        db.executescript(SCHEMA)


def now() -> int:
    return int(time.time())


def get_user(uid):
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def get_user_by_email(email):
    return get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


# ---------------------------------------------------------------- шаблони

@app.template_filter("dt")
def fmt_dt(ts):
    if not ts:
        return "—"
    return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M:%S")


RESULT_LABELS = {
    "success": ("Успішний вхід", "ok"),
    "password_ok_2fa": ("Пароль вірний, очікується 2FA", "info"),
    "bad_password": ("Невірний пароль", "bad"),
    "unknown_user": ("Невідомий email", "bad"),
    "locked": ("Акаунт тимчасово заблоковано", "bad"),
    "locked_attempt": ("Спроба входу у заблокований акаунт", "bad"),
    "blocked_admin": ("Заблоковано адміністратором", "bad"),
    "ip_throttled": ("Забагато спроб з IP", "bad"),
    "2fa_failed": ("Невірний код 2FA", "bad"),
    "oidc_failed": ("Помилка OIDC", "bad"),
    "logout": ("Вихід", "info"),
    "password_reset": ("Пароль змінено (reset)", "info"),
    "admin_block": ("Адмін заблокував", "info"),
    "admin_unblock": ("Адмін розблокував", "info"),
}


@app.template_filter("result_label")
def result_label(code):
    return RESULT_LABELS.get(code, (code, "info"))


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


@app.context_processor
def inject_globals():
    return dict(csrf_token=csrf_token, current_user=g.get("user"),
                oidc_enabled=OIDC_ENABLED, oidc_name=OIDC_NAME, dev_mailbox=DEV_MAILBOX)


# ---------------------------------------------------------------- запит/відповідь

@app.before_request
def before_request():
    # Один адрес сайту (127.0.0.1 -> localhost), інакше cookie сесії і вхід через Google розходяться
    canonical_host = urllib.parse.urlparse(BASE_URL).netloc
    if request.method == "GET" and not app.testing and request.host != canonical_host:
        return redirect(BASE_URL + request.full_path.rstrip("?"))

    # CSRF-захист для всіх POST-форм
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        if not sent or not hmac.compare_digest(sent, session.get("_csrf", "")):
            abort(400, "Невірний CSRF-токен. Оновіть сторінку і спробуйте ще раз.")

    g.user = None
    uid = session.get("uid")
    if uid:
        user = get_user(uid)
        # Сесія недійсна: акаунт видалено/заблоковано або пароль змінено після входу
        if (user is None or user["is_blocked"]
                or user["pw_changed_at"] > session.get("auth_time", 0)):
            session.clear()
            if user is not None and user["is_blocked"]:
                flash("Ваш обліковий запис заблоковано адміністратором.", "error")
        else:
            g.user = user


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"   # токени в URL не потраплять у Referer
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; form-action 'self' https://accounts.google.com")
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


def client_ip():
    return request.remote_addr or "?"


def log_event(result, user=None, email=None, method="password", detail=None):
    db = get_db()
    db.execute(
        "INSERT INTO login_log(user_id, email, ip, user_agent, method, result, detail, ts) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (user["id"] if user else None, (user["email"] if user else email) or None, client_ip(),
         (request.user_agent.string or "")[:300], method, result, detail, now()))
    db.commit()


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Увійдіть, щоб продовжити.", "info")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """RBAC: доступ лише для перелічених ролей."""
    def decorator(view):
        @functools.wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def http_error(err):
    return render_template("error.html", code=err.code, message=err.description), err.code


# ---------------------------------------------------------------- CAPTCHA

def captcha_mac(captcha_id, answer):
    msg = f"{captcha_id}:{answer.upper()}".encode()
    return hmac.new(app.config["SECRET_KEY"].encode(), msg, hashlib.sha256).hexdigest()


@app.route("/captcha.svg")
def captcha_image():
    db = get_db()
    db.execute("DELETE FROM captchas WHERE expires_at < ?", (now(),))
    old = session.pop("captcha_id", None)
    if old:
        db.execute("DELETE FROM captchas WHERE id = ?", (old,))
    cid = secrets.token_urlsafe(16)
    text = captcha.random_text()
    db.execute("INSERT INTO captchas(id, answer_mac, expires_at) VALUES (?,?,?)",
               (cid, captcha_mac(cid, text), now() + CAPTCHA_TTL))
    db.commit()
    session["captcha_id"] = cid
    return Response(captcha.render_svg(text), mimetype="image/svg+xml",
                    headers={"Cache-Control": "no-store"})


def check_captcha(answer) -> bool:
    """Одноразова перевірка: запис видаляється за будь-якого результату."""
    cid = session.pop("captcha_id", None)
    if not cid:
        return False
    db = get_db()
    row = db.execute("SELECT * FROM captchas WHERE id = ?", (cid,)).fetchone()
    db.execute("DELETE FROM captchas WHERE id = ?", (cid,))
    db.commit()
    if row is None or row["expires_at"] < now():
        return False
    answer = (answer or "").strip().replace(" ", "")
    return hmac.compare_digest(row["answer_mac"], captcha_mac(cid, answer))


# ---------------------------------------------------------------- токени і пошта

def token_hash(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def create_token(user_id, purpose, ttl):
    """Випадковий одноразовий токен; у БД зберігається лише його SHA-256."""
    raw = secrets.token_urlsafe(32)
    db = get_db()
    db.execute("UPDATE tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL",
               (now(), user_id, purpose))
    db.execute("INSERT INTO tokens(user_id, purpose, token_hash, expires_at, created_at) "
               "VALUES (?,?,?,?,?)", (user_id, purpose, token_hash(raw), now() + ttl, now()))
    db.commit()
    return raw


def find_token(raw, purpose):
    """Повертає (рядок токена, помилка)."""
    row = get_db().execute("SELECT * FROM tokens WHERE token_hash = ? AND purpose = ?",
                           (token_hash(raw or ""), purpose)).fetchone()
    if row is None:
        return None, "Посилання недійсне."
    if row["used_at"]:
        return None, "Посилання вже було використане."
    if row["expires_at"] < now():
        return None, "Термін дії посилання минув."
    return row, None


def mark_token_used(token_id):
    db = get_db()
    db.execute("UPDATE tokens SET used_at = ? WHERE id = ?", (now(), token_id))
    db.commit()


def recently_sent(user_id, purpose):
    row = get_db().execute("SELECT MAX(created_at) AS t FROM tokens WHERE user_id = ? AND purpose = ?",
                           (user_id, purpose)).fetchone()
    return row["t"] and now() - row["t"] < EMAIL_RESEND_COOLDOWN


def send_email(to, subject, body, link=None):
    if DEV_MAILBOX:
        db = get_db()
        db.execute("INSERT INTO outbox(to_addr, subject, body, link, ts) VALUES (?,?,?,?,?)",
                   (to, subject, body, link, now()))
        db.commit()
    print(f"\n=== EMAIL to {to}: {subject}\n{body}\n===\n", flush=True)
    if not SMTP_HOST:
        return
    msg = EmailMessage()
    msg["From"] = SMTP_FROM
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        ctx = ssl.create_default_context()
        if SMTP_SSL:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ctx, timeout=15) as s:
                s.login(SMTP_USER, SMTP_PASSWORD)
                s.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as s:
                s.starttls(context=ctx)
                if SMTP_USER:
                    s.login(SMTP_USER, SMTP_PASSWORD)
                s.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        app.logger.error("SMTP error: %s", exc)
        flash("Не вдалося надіслати лист (помилка SMTP). Перевірте налаштування.", "error")


def send_activation(user):
    raw = create_token(user["id"], "activate", ACTIVATION_TTL)
    link = f"{BASE_URL}{url_for('activate', token=raw)}"
    hours = ACTIVATION_TTL // 3600
    send_email(user["email"], "Активація облікового запису",
               f"Вітаємо, {user['name']}!\n\nДля активації облікового запису перейдіть за посиланням:\n"
               f"{link}\n\nПосилання одноразове і дійсне {hours} год.\n"
               f"Якщо ви не реєструвалися - просто проігноруйте цей лист.", link)


def send_reset(user):
    raw = create_token(user["id"], "reset", RESET_TTL)
    link = f"{BASE_URL}{url_for('reset_password', token=raw)}"
    send_email(user["email"], "Відновлення пароля",
               f"Вітаємо, {user['name']}!\n\nМи отримали запит на відновлення пароля.\n"
               f"Щоб встановити новий пароль, перейдіть за посиланням:\n{link}\n\n"
               f"Посилання одноразове і дійсне {RESET_TTL // 60} хв.\n"
               f"Якщо ви не робили запит - проігноруйте лист, ваш пароль не зміниться.", link)


# ---------------------------------------------------------------- вхід/brute force

def ip_throttled():
    since = now() - IP_WINDOW_MINUTES * 60
    row = get_db().execute(
        "SELECT COUNT(*) AS c FROM login_log WHERE ip = ? AND ts > ? AND result IN "
        "('bad_password', 'unknown_user', '2fa_failed', 'locked_attempt')",
        (client_ip(), since)).fetchone()
    return row["c"] >= IP_MAX_FAILED


def register_failure(user, result, method="password"):
    """Збільшує лічильник невдалих спроб; після ліміту - тимчасове блокування."""
    db = get_db()
    attempts = user["failed_attempts"] + 1
    if attempts >= MAX_FAILED_ATTEMPTS:
        db.execute("UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                   (now() + LOCKOUT_MINUTES * 60, user["id"]))
        db.commit()
        log_event(result, user, method=method, detail=f"спроба {attempts}/{MAX_FAILED_ATTEMPTS}")
        log_event("locked", user, method=method, detail=f"блокування на {LOCKOUT_MINUTES} хв")
        return 0
    db.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (attempts, user["id"]))
    db.commit()
    log_event(result, user, method=method, detail=f"спроба {attempts}/{MAX_FAILED_ATTEMPTS}")
    return MAX_FAILED_ATTEMPTS - attempts


def account_gate(user, method):
    """Перевірка блокувань перед автентифікацією. Повертає текст помилки або None."""
    if user["is_blocked"]:
        log_event("blocked_admin", user, method=method)
        return "Обліковий запис заблоковано адміністратором."
    if user["locked_until"] > now():
        minutes = (user["locked_until"] - now()) // 60 + 1
        log_event("locked_attempt", user, method=method)
        return (f"Обліковий запис тимчасово заблоковано через забагато невдалих спроб. "
                f"Спробуйте через {minutes} хв.")
    return None


def finish_login(user, method):
    next_url = session.get("next_url")
    session.clear()                      # нова сесія - захист від session fixation
    session.permanent = True
    session["uid"] = user["id"]
    session["auth_time"] = now()
    db = get_db()
    db.execute("UPDATE users SET failed_attempts = 0, locked_until = 0, last_login_at = ? WHERE id = ?",
               (now(), user["id"]))
    db.commit()
    log_event("success", user, method=method)
    flash("Вхід виконано.", "success")
    if next_url and next_url.startswith("/") and not next_url.startswith("//"):
        return redirect(next_url)
    return redirect(url_for("profile"))


def start_second_factor_or_login(user, method):
    if user["totp_enabled"]:
        next_url = session.get("next_url")
        session.clear()
        session["pending_2fa"] = {"uid": user["id"], "exp": now() + PENDING_2FA_TTL, "method": method}
        session["next_url"] = next_url
        log_event("password_ok_2fa", user, method=method)
        return redirect(url_for("login_2fa"))
    return finish_login(user, method)


def verify_totp(user, code) -> bool:
    """TOTP (RFC 6238) з вікном ±1 крок і захистом від повторного використання коду."""
    code = (code or "").replace(" ", "")
    if not user["totp_secret"] or not re.fullmatch(r"\d{6}", code):
        return False
    totp = pyotp.TOTP(user["totp_secret"])
    current = now() // 30
    for step in (current - 1, current, current + 1):
        if step <= user["totp_last_step"]:
            continue
        if hmac.compare_digest(totp.at(step * 30), code):
            db = get_db()
            db.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user["id"]))
            db.commit()
            return True
    return False


# ---------------------------------------------------------------- маршрути: публічні

@app.route("/")
def index():
    if g.user:
        return redirect(url_for("profile"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("profile"))
    form = {"name": "", "email": ""}
    errors = []
    if request.method == "POST":
        form["name"] = request.form.get("name", "").strip()
        form["email"] = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")

        captcha_ok = check_captcha(request.form.get("captcha"))
        if request.form.get("website"):        # honeypot-поле, людина його не бачить
            captcha_ok = False
        if not 2 <= len(form["name"]) <= 60:
            errors.append("Ім'я має містити від 2 до 60 символів.")
        if not EMAIL_RE.match(form["email"]) or len(form["email"]) > 254:
            errors.append("Невірний формат email.")
        errors += password_errors(password, form["email"], form["name"])
        if password != password2:
            errors.append("Паролі не збігаються.")
        if not captcha_ok:
            errors.append("Невірно введено CAPTCHA (або її термін дії минув). Спробуйте ще раз.")

        if not errors:
            existing = get_user_by_email(form["email"])
            if existing:
                # Не розкриваємо, що email зайнятий: власнику надсилається лист-попередження
                send_email(existing["email"], "Спроба повторної реєстрації",
                           "Хтось намагався зареєструватися з вашим email. Якщо це ви і забули "
                           f"пароль - скористайтеся відновленням: {BASE_URL}{url_for('forgot_password')}")
            else:
                db = get_db()
                cur = db.execute(
                    "INSERT INTO users(email, name, password_hash, created_at, pw_changed_at) "
                    "VALUES (?,?,?,?,?)",
                    (form["email"], form["name"], hash_password(password), now(), 0))
                db.commit()
                send_activation(get_user(cur.lastrowid))
            return render_template("registered.html", email=form["email"])
    return render_template("register.html", form=form, errors=errors)


@app.route("/password-check", methods=["POST"])
def password_check():
    """Серверна перевірка політики для живої підказки у формі."""
    return {"errors": password_errors(request.form.get("password", ""),
                                      request.form.get("email", ""), request.form.get("name", ""))}


@app.route("/activate/<token>")
def activate(token):
    row, error = find_token(token, "activate")
    if error:
        return render_template("message.html", title="Активація не вдалася",
                               text=error + " Увійдіть у профіль і надішліть нове посилання.", kind="error")
    mark_token_used(row["id"])
    db = get_db()
    db.execute("UPDATE users SET is_activated = 1 WHERE id = ?", (row["user_id"],))
    db.commit()
    return render_template("message.html", title="Обліковий запис активовано",
                           text="Дякуємо! Ваш email підтверджено.", kind="success",
                           action=(url_for("profile") if g.user else url_for("login"), "Продовжити"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("profile"))
    if request.method == "GET" and request.args.get("next"):
        session["next_url"] = request.args["next"]
    email = ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        generic = "Невірний email або пароль."

        if ip_throttled():
            log_event("ip_throttled", email=email)
            flash(f"Забагато невдалих спроб з вашої IP-адреси. Спробуйте через {IP_WINDOW_MINUTES} хв.", "error")
            return render_template("login.html", email=email), 429

        user = get_user_by_email(email) if email else None
        if user is None:
            verify_password(None, password)          # вирівнювання часу відповіді
            log_event("unknown_user", email=email)
            flash(generic, "error")
            return render_template("login.html", email=email)

        gate = account_gate(user, "password")
        if gate:
            flash(gate, "error")
            return render_template("login.html", email=email)

        if not verify_password(user["password_hash"], password):
            left = register_failure(user, "bad_password")
            if left == 0:
                flash(f"Перевищено ліміт невдалих спроб. Обліковий запис заблоковано на {LOCKOUT_MINUTES} хв.", "error")
            else:
                flash(generic + (f" Залишилось спроб: {left}." if SHOW_REMAINING_ATTEMPTS else ""), "error")
            return render_template("login.html", email=email)

        return start_second_factor_or_login(user, "password")
    return render_template("login.html", email=email)


@app.route("/login/2fa", methods=["GET", "POST"])
def login_2fa():
    pending = session.get("pending_2fa")
    if not pending or pending["exp"] < now():
        session.pop("pending_2fa", None)
        flash("Сесія підтвердження минула. Увійдіть ще раз.", "info")
        return redirect(url_for("login"))
    user = get_user(pending["uid"])
    if user is None:
        session.clear()
        return redirect(url_for("login"))
    if request.method == "POST":
        gate = account_gate(user, pending["method"] + "+totp")
        if gate:
            session.pop("pending_2fa", None)
            flash(gate, "error")
            return redirect(url_for("login"))
        if verify_totp(user, request.form.get("code")):
            return finish_login(user, pending["method"] + "+totp")
        left = register_failure(user, "2fa_failed", pending["method"] + "+totp")
        if left == 0:
            session.pop("pending_2fa", None)
            flash(f"Перевищено ліміт спроб. Обліковий запис заблоковано на {LOCKOUT_MINUTES} хв.", "error")
            return redirect(url_for("login"))
        flash(f"Невірний код. Залишилось спроб: {left}.", "error")
    return render_template("login_2fa.html", user=user)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event("logout", g.user, method="—")
    session.clear()
    flash("Ви вийшли з системи.", "info")
    return redirect(url_for("login"))


@app.route("/forgot", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = get_user_by_email(email)
        if user and not user["is_blocked"] and not recently_sent(user["id"], "reset"):
            send_reset(user)
        # Однакова відповідь незалежно від існування акаунта (захист від енумерації)
        return render_template("message.html", title="Перевірте пошту",
                               text="Якщо обліковий запис з таким email існує, ми надіслали на нього "
                                    f"посилання для відновлення пароля. Посилання дійсне {RESET_TTL // 60} хв.",
                               kind="info", action=(url_for("login"), "До входу"))
    return render_template("forgot.html", email="")


@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token):
    row, error = find_token(token, "reset")
    if error:
        return render_template("message.html", title="Відновлення неможливе",
                               text=error + " Створіть новий запит на відновлення.", kind="error",
                               action=(url_for("forgot_password"), "Новий запит"))
    user = get_user(row["user_id"])
    errors = []
    if request.method == "POST":
        password = request.form.get("password", "")
        errors = password_errors(password, user["email"], user["name"])
        if password != request.form.get("password2", ""):
            errors.append("Паролі не збігаються.")
        if not errors:
            mark_token_used(row["id"])
            db = get_db()
            db.execute("UPDATE users SET password_hash = ?, pw_changed_at = ?, failed_attempts = 0, "
                       "locked_until = 0 WHERE id = ?", (hash_password(password), now(), user["id"]))
            db.execute("UPDATE tokens SET used_at = ? WHERE user_id = ? AND purpose = 'reset' "
                       "AND used_at IS NULL", (now(), user["id"]))
            db.commit()
            log_event("password_reset", user, method="email-token")
            send_email(user["email"], "Пароль змінено",
                       "Пароль вашого облікового запису щойно змінено. Якщо це були не ви - "
                       "негайно відновіть пароль і зверніться до адміністратора.")
            session.clear()
            flash("Пароль змінено. Увійдіть з новим паролем.", "success")
            return redirect(url_for("login"))
    return render_template("reset.html", user=user, errors=errors, token=token)


# ---------------------------------------------------------------- OpenID Connect

_oidc_meta = {}


def http_json(url, data=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15, context=ssl.create_default_context()) as resp:
        return json.loads(resp.read().decode())


def oidc_metadata():
    if not _oidc_meta:
        _oidc_meta.update(http_json(OIDC_DISCOVERY_URL))
    return _oidc_meta


def b64url_decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


@app.route("/auth/oidc")
def oidc_login():
    if not OIDC_ENABLED:
        abort(404)
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    session["oidc"] = {"state": state, "nonce": nonce, "verifier": verifier}
    params = {
        "client_id": OIDC_CLIENT_ID,
        "response_type": "code",
        "scope": "openid email profile",
        "redirect_uri": f"{BASE_URL}{url_for('oidc_callback')}",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    return redirect(oidc_metadata()["authorization_endpoint"] + "?" + urllib.parse.urlencode(params))


@app.route("/auth/oidc/callback")
def oidc_callback():
    if not OIDC_ENABLED:
        abort(404)
    stored = session.pop("oidc", None)

    def fail(reason):
        log_event("oidc_failed", method=f"oidc:{OIDC_PROVIDER}", detail=reason)
        flash(f"Не вдалося увійти через {OIDC_NAME}: {reason}", "error")
        return redirect(url_for("login"))

    if request.args.get("error"):
        return fail(request.args["error"])
    if not stored or not hmac.compare_digest(request.args.get("state", ""), stored["state"]):
        return fail("невірний параметр state")
    try:
        meta = oidc_metadata()
        tokens = http_json(meta["token_endpoint"], {
            "grant_type": "authorization_code",
            "code": request.args.get("code", ""),
            "redirect_uri": f"{BASE_URL}{url_for('oidc_callback')}",
            "client_id": OIDC_CLIENT_ID,
            "client_secret": OIDC_CLIENT_SECRET,
            "code_verifier": stored["verifier"],
        })
        # ID Token отримано напряму від token endpoint по TLS, тому згідно з
        # OpenID Connect Core 3.1.3.7 перевірку підпису замінює перевірка TLS-сертифіката;
        # решту claims перевіряємо самостійно.
        claims = json.loads(b64url_decode(tokens["id_token"].split(".")[1]))
    except (urllib.error.URLError, KeyError, ValueError, IndexError) as exc:
        return fail(f"помилка обміну коду ({exc.__class__.__name__})")

    issuer = meta.get("issuer", "")
    if claims.get("iss") not in (issuer, issuer.replace("https://", "")):
        return fail("невірний issuer")
    aud = claims.get("aud")
    if OIDC_CLIENT_ID not in (aud if isinstance(aud, list) else [aud]):
        return fail("невірний audience")
    if claims.get("exp", 0) < now():
        return fail("ID token прострочений")
    if not hmac.compare_digest(claims.get("nonce", ""), stored["nonce"]):
        return fail("невірний nonce")
    email = (claims.get("email") or "").lower()
    if not email or claims.get("email_verified") is not True:
        return fail("email не підтверджено провайдером")

    db = get_db()
    sub = claims["sub"]
    user = db.execute("SELECT * FROM users WHERE oauth_provider = ? AND oauth_sub = ?",
                      (OIDC_PROVIDER, sub)).fetchone()
    if user is None:
        user = get_user_by_email(email)
        if user is not None:
            # Прив'язка до існуючого акаунта з тим самим підтвердженим email
            db.execute("UPDATE users SET oauth_provider = ?, oauth_sub = ?, is_activated = 1 WHERE id = ?",
                       (OIDC_PROVIDER, sub, user["id"]))
        else:
            name = (claims.get("name") or email.split("@")[0])[:60]
            db.execute("INSERT INTO users(email, name, password_hash, is_activated, oauth_provider, "
                       "oauth_sub, created_at) VALUES (?,?,NULL,1,?,?,?)",
                       (email, name, OIDC_PROVIDER, sub, now()))
        db.commit()
        user = db.execute("SELECT * FROM users WHERE oauth_provider = ? AND oauth_sub = ?",
                          (OIDC_PROVIDER, sub)).fetchone()

    method = f"oidc:{OIDC_PROVIDER}"
    gate = account_gate(user, method)
    if gate:
        flash(gate, "error")
        return redirect(url_for("login"))
    return start_second_factor_or_login(user, method)


# ---------------------------------------------------------------- профіль користувача

@app.route("/profile")
@login_required
def profile():
    return render_template("profile.html", user=g.user)


@app.route("/profile/resend-activation", methods=["POST"])
@login_required
def resend_activation():
    if g.user["is_activated"]:
        flash("Обліковий запис вже активовано.", "info")
    elif recently_sent(g.user["id"], "activate"):
        flash(f"Лист можна надсилати не частіше ніж раз на {EMAIL_RESEND_COOLDOWN} с.", "error")
    else:
        send_activation(g.user)
        flash("Нове посилання для активації надіслано на вашу пошту.", "success")
    return redirect(url_for("profile"))


def qr_svg(uri):
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    return img.to_string(encoding="unicode")


@app.route("/profile/2fa/setup", methods=["GET", "POST"])
@login_required
def totp_setup():
    user = g.user
    if user["totp_enabled"]:
        return redirect(url_for("profile"))
    if not user["is_activated"]:
        flash("Спочатку активуйте обліковий запис через email.", "error")
        return redirect(url_for("profile"))
    db = get_db()
    if request.method == "GET" or not user["totp_secret"]:
        db.execute("UPDATE users SET totp_secret = ?, totp_last_step = 0 WHERE id = ?",
                   (pyotp.random_base32(), user["id"]))
        db.commit()
        user = get_user(user["id"])
    if request.method == "POST":
        if verify_totp(user, request.form.get("code")):
            db.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (user["id"],))
            db.commit()
            flash("Двофакторну автентифікацію увімкнено.", "success")
            return redirect(url_for("profile"))
        flash("Невірний код. Перевірте час на телефоні і спробуйте ще раз.", "error")
    uri = pyotp.TOTP(user["totp_secret"]).provisioning_uri(name=user["email"])
    return render_template("totp_setup.html", qr=qr_svg(uri), secret=user["totp_secret"])


@app.route("/profile/2fa/disable", methods=["POST"])
@login_required
def totp_disable():
    if not g.user["totp_enabled"]:
        return redirect(url_for("profile"))
    if verify_totp(g.user, request.form.get("code")):
        db = get_db()
        db.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?", (g.user["id"],))
        db.commit()
        flash("Двофакторну автентифікацію вимкнено.", "info")
    else:
        flash("Невірний код 2FA - вимкнення скасовано.", "error")
    return redirect(url_for("profile"))


# ---------------------------------------------------------------- адміністратор

@app.route("/admin/users")
@role_required("admin")
def admin_users():
    users = get_db().execute("""
        SELECT u.*,
          (SELECT COUNT(*) FROM login_log l WHERE l.user_id = u.id
             AND l.result IN ('bad_password', '2fa_failed') AND l.ts > ?) AS fails_24h
        FROM users u ORDER BY u.id""", (now() - 86400,)).fetchall()
    return render_template("admin_users.html", users=users, now=now())


@app.route("/admin/users/<int:uid>/<action>", methods=["POST"])
@role_required("admin")
def admin_user_action(uid, action):
    user = get_user(uid) or abort(404)
    if user["id"] == g.user["id"]:
        flash("Не можна змінювати статус власного облікового запису.", "error")
        return redirect(url_for("admin_users"))
    db = get_db()
    if action == "block":
        db.execute("UPDATE users SET is_blocked = 1 WHERE id = ?", (uid,))
        log_event("admin_block", user, method="admin", detail=f"адмін {g.user['email']}")
        flash(f"Обліковий запис {user['email']} заблоковано.", "success")
    elif action == "unblock":
        db.execute("UPDATE users SET is_blocked = 0, locked_until = 0, failed_attempts = 0 WHERE id = ?", (uid,))
        log_event("admin_unblock", user, method="admin", detail=f"адмін {g.user['email']}")
        flash(f"Обліковий запис {user['email']} розблоковано.", "success")
    else:
        abort(400)
    db.commit()
    return redirect(url_for("admin_users"))


@app.route("/admin/logs")
@role_required("admin")
def admin_logs():
    db = get_db()
    rows = db.execute("SELECT * FROM login_log ORDER BY id DESC LIMIT 500").fetchall()
    summary = db.execute("""
        SELECT email, ip,
               SUM(result IN ('bad_password', 'unknown_user', '2fa_failed', 'locked_attempt')) AS fails,
               SUM(result = 'success') AS ok,
               SUM(result = 'locked') AS locks,
               MAX(ts) AS last_ts
        FROM login_log WHERE ts > ? AND method != 'admin' AND result != 'logout' AND email IS NOT NULL
        GROUP BY email, ip ORDER BY fails DESC, last_ts DESC LIMIT 50""", (now() - 86400,)).fetchall()
    return render_template("admin_logs.html", rows=rows, summary=summary)


# ---------------------------------------------------------------- dev-поштова скринька

@app.route("/dev/mailbox")
def dev_mailbox():
    if not DEV_MAILBOX:
        abort(404)
    mails = get_db().execute("SELECT * FROM outbox ORDER BY id DESC LIMIT 50").fetchall()
    return render_template("mailbox.html", mails=mails)


# ---------------------------------------------------------------- CLI

@app.cli.command("init-db")
def init_db_command():
    init_db()
    click.echo("БД створено.")


@app.cli.command("create-admin")
@click.option("--email", prompt=True)
@click.option("--name", prompt=True, default="Administrator")
@click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
def create_admin(email, name, password):
    """Створити адміністратора (або підвищити існуючого користувача до admin)."""
    init_db()
    email = email.strip().lower()
    errors = password_errors(password, email, name)
    if errors:
        raise click.ClickException(" ".join(errors))
    with sqlite3.connect(app.config["DATABASE"]) as db:
        if db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
            db.execute("UPDATE users SET role = 'admin', is_activated = 1, password_hash = ?, "
                       "pw_changed_at = ? WHERE email = ?", (hash_password(password), now(), email))
        else:
            db.execute("INSERT INTO users(email, name, password_hash, role, is_activated, created_at) "
                       "VALUES (?,?,?, 'admin', 1, ?)", (email, name, hash_password(password), now()))
    click.echo(f"Адміністратор {email} готовий.")


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
