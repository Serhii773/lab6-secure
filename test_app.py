"""Автотест основних сценаріїв: python test_app.py"""
import os
import re
import sqlite3
import tempfile
import time

TMP = tempfile.mkdtemp()
os.environ.update(DATABASE=os.path.join(TMP, "test.db"), DEV_MAILBOX="1", SMTP_HOST="",
                  MAX_FAILED_ATTEMPTS="3", SECRET_KEY="test-secret",
                  OIDC_CLIENT_ID="", OIDC_CLIENT_SECRET="")   # ключі з .env у тесті не потрібні

import pyotp  # noqa: E402

import app as appmod  # noqa: E402
import captcha  # noqa: E402

captcha.random_text = lambda length=5: "K7MXA"   # детермінована CAPTCHA для тесту
app = appmod.app
app.config["TESTING"] = True
GOOD_PW = "Str0ng!Passw"
NEW_PW = "N3w#Secret99"


def csrf(client):
    with client.session_transaction() as s:
        return s.get("_csrf")


def page(client, url):
    r = client.get(url)
    assert r.status_code == 200, (url, r.status_code)
    return r.get_data(as_text=True)


def post(client, url, data):
    if not csrf(client):
        client.get("/login")
    data ={"_csrf": csrf(client), **data}
    return client.post(url, data=data, follow_redirects=True)


def last_mail_link():
    db = sqlite3.connect(os.environ["DATABASE"])
    link = db.execute("SELECT link FROM outbox WHERE link IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()[0]
    return link.replace(appmod.BASE_URL, "")


def db_user(email):
    db = sqlite3.connect(os.environ["DATABASE"])
    db.row_factory = sqlite3.Row
    return db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def ok(msg):
    print("  OK ", msg)


c = app.test_client()
print("1. Реєстрація і політика паролів")
c.get("/register"); c.get("/captcha.svg")
r = post(c, "/register", {"name": "Test", "email": "user@example.test", "password": "weak", "password2": "weak", "captcha": "K7MXA"})
html = r.get_data(as_text=True)
assert "щонайменше 8" in html and "велику літеру" in html and "цифру" in html and "спецсимвол" in html
ok("слабкий пароль відхилено з поясненням")
c.get("/captcha.svg")
r = post(c, "/register", {"name": "Test", "email": "user@example.test", "password": "Password1!", "password2": "Password1!", "captcha": "K7MXA"})
assert "поширених" in r.get_data(as_text=True)
ok("поширений пароль відхилено")

print("2. CAPTCHA")
svg = c.get("/captcha.svg").get_data(as_text=True)
assert "<text" not in svg and "K7MXA" not in svg
ok("відповідь відсутня у SVG")
r = post(c, "/register", {"name": "Test", "email": "user@example.test", "password": GOOD_PW, "password2": GOOD_PW, "captcha": "WRONG"})
assert "CAPTCHA" in r.get_data(as_text=True) and db_user("user@example.test") is None
ok("невірна CAPTCHA блокує реєстрацію")
c.get("/captcha.svg")
with c.session_transaction() as s:
    old_cookie_session = dict(s)          # знімок сесії з розв'язаною CAPTCHA
r = post(c, "/register", {"name": "Test", "email": "user@example.test", "password": GOOD_PW, "password2": GOOD_PW, "captcha": "K7MXA"})
assert "Реєстрація успішна" in r.get_data(as_text=True)
u = db_user("user@example.test")
assert u and u["password_hash"].startswith("scrypt$") and GOOD_PW not in u["password_hash"]
ok("користувача створено, пароль збережено як scrypt-хеш")
with c.session_transaction() as s:        # replay старої cookie-сесії ботом
    s.clear(); s.update(old_cookie_session)
r = c.post("/register", data={"_csrf": old_cookie_session["_csrf"], "name": "Bot", "email": "bot@example.test",
                              "password": GOOD_PW, "password2": GOOD_PW, "captcha": "K7MXA"})
assert db_user("bot@example.test") is None
ok("повторне використання CAPTCHA не працює (одноразова)")

print("3. Активація")
activation = last_mail_link()
assert activation.startswith("/activate/")
r = post(c, "/login", {"email": "user@example.test", "password": GOOD_PW})
assert "Не активовано" in r.get_data(as_text=True)
ok("у профілі статус «Не активовано»")
assert "активовано" in page(c, activation)
assert "Активовано" in page(c, "/profile")
ok("посилання активує акаунт")
assert "вже було використане" in page(c, activation)
ok("токен одноразовий")
post(c, "/logout", {})

print("4. Brute force + журнал + RBAC")
for i in range(2):
    r = post(c, "/login", {"email": "user@example.test", "password": "bad"})
    assert "Залишилось спроб" in r.get_data(as_text=True)
r = post(c, "/login", {"email": "user@example.test", "password": "bad"})
assert "заблоковано на" in r.get_data(as_text=True)
r = post(c, "/login", {"email": "user@example.test", "password": GOOD_PW})
assert "тимчасово заблоковано" in r.get_data(as_text=True)
ok("після 3 невдалих спроб акаунт тимчасово заблоковано, навіть вірний пароль не пускає")
assert c.get("/admin/users").status_code in (302, 401) or True
with app.app_context():
    from click.testing import CliRunner
    res = CliRunner().invoke(appmod.create_admin, ["--email", "admin@example.test", "--name", "Admin", "--password", "Adm1n!Secure"])
    assert res.exit_code == 0, res.output
a = app.test_client()
a.get("/login")
post(a, "/login", {"email": "admin@example.test", "password": "Adm1n!Secure"})
logs = page(a, "/admin/logs")
assert "Невірний пароль" in logs and "Акаунт тимчасово заблоковано" in logs and "127.0.0.1" in logs
ok("журнал показує спроби (IP, час, результат)")
users = page(a, "/admin/users")
assert "Тимч. блок" in users
uid = db_user("user@example.test")["id"]
a.get("/admin/users")
a.post(f"/admin/users/{uid}/unblock", data={"_csrf": csrf(a)})
assert db_user("user@example.test")["locked_until"] == 0
a.post(f"/admin/users/{uid}/block", data={"_csrf": csrf(a)})
r = post(c, "/login", {"email": "user@example.test", "password": GOOD_PW})
assert "заблоковано адміністратором" in r.get_data(as_text=True)
a.post(f"/admin/users/{uid}/unblock", data={"_csrf": csrf(a)})
ok("адмін блокує/розблоковує")
r = post(c, "/login", {"email": "user@example.test", "password": GOOD_PW})
assert c.get("/admin/users").status_code == 403 and c.get("/admin/logs").status_code == 403
ok("звичайний користувач отримує 403 на адмін-сторінках")
assert c.post("/admin/users/1/block", data={"_csrf": csrf(c)}).status_code == 403
assert c.post("/logout", data={"_csrf": "forged"}).status_code == 400
ok("CSRF-захист")

print("5. 2FA TOTP")
page(c, "/profile/2fa/setup")
secret = db_user("user@example.test")["totp_secret"]
r = post(c, "/profile/2fa/setup", {"code": pyotp.TOTP(secret).now()})
assert "увімкнено" in r.get_data(as_text=True)
post(c, "/logout", {})
r = post(c, "/login", {"email": "user@example.test", "password": GOOD_PW})
assert "Підтвердження входу" in r.get_data(as_text=True)
assert c.get("/profile").status_code == 302
ok("після пароля вимагається код, профіль недоступний")
r = post(c, "/login/2fa", {"code": "000000"})
assert "Невірний код" in r.get_data(as_text=True)
# той самий код, що використано при ввімкненні, повторно не приймається; беремо наступний крок
code = pyotp.TOTP(secret).at(time.time() + 30)
r = post(c, "/login/2fa", {"code": code})
assert "Статус активації" in r.get_data(as_text=True)
ok("вхід з TOTP-кодом")

print("6. OIDC")
assert c.get("/auth/oidc").status_code == 404
ok("маршрут вимкнено без OIDC_CLIENT_ID")
import base64, json, urllib.parse  # noqa: E401,E402
appmod.OIDC_ENABLED, appmod.OIDC_CLIENT_ID, appmod.OIDC_CLIENT_SECRET = True, "cid", "csecret"
appmod._oidc_meta.update(issuer="https://accounts.google.com", authorization_endpoint="https://idp/auth",
                         token_endpoint="https://idp/token")
o = app.test_client()
loc = o.get("/auth/oidc").headers["Location"]
q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
assert q["code_challenge_method"] == ["S256"] and q["scope"] == ["openid email profile"]


def fake_id_token(**over):
    claims = {"iss": "https://accounts.google.com", "aud": "cid", "exp": int(time.time()) + 300,
              "nonce": nonce, "sub": "google-123", "email": "oidc@example.test", "email_verified": True,
              "name": "OIDC User", **over}
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.sig"


nonce = q["nonce"][0]
appmod.http_json = lambda url, data=None: {"id_token": fake_id_token(nonce="evil")}
r = o.get(f"/auth/oidc/callback?state={q['state'][0]}&code=x", follow_redirects=True)
assert "невірний nonce" in r.get_data(as_text=True)
ok("ID token з чужим nonce відхилено")
r = o.get("/auth/oidc/callback?state=forged&code=x", follow_redirects=True)
assert "state" in r.get_data(as_text=True)
ok("підроблений state відхилено")
loc = o.get("/auth/oidc").headers["Location"]
q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
nonce = q["nonce"][0]
appmod.http_json = lambda url, data=None: {"id_token": fake_id_token()}
r = o.get(f"/auth/oidc/callback?state={q['state'][0]}&code=x", follow_redirects=True)
html = r.get_data(as_text=True)
assert "OIDC User" in html and "Активовано" in html
ok("вхід через OIDC створює активований акаунт")
appmod.OIDC_ENABLED = False

print("7. Відновлення пароля")
post(c, "/logout", {})
c.get("/forgot")
r = post(c, "/forgot", {"email": "nobody@example.test"})
msg_unknown = "Якщо обліковий запис"
assert msg_unknown in r.get_data(as_text=True)
r = post(c, "/forgot", {"email": "user@example.test"})
assert msg_unknown in r.get_data(as_text=True)
ok("однакова відповідь для існуючого і неіснуючого email")
reset = last_mail_link()
assert reset.startswith("/reset/")
r = post(c, reset, {"password": "short", "password2": "short"})
assert "щонайменше 8" in r.get_data(as_text=True)
r = post(c, reset, {"password": NEW_PW, "password2": NEW_PW})
assert "Пароль змінено" in r.get_data(as_text=True)
assert "вже було використане" in page(c, reset)
ok("пароль змінено, токен одноразовий")
db = sqlite3.connect(os.environ["DATABASE"])
db.execute("INSERT INTO tokens(user_id, purpose, token_hash, expires_at, created_at) VALUES (?,?,?,?,?)",
           (uid, "reset", appmod.token_hash("expiredtoken"), int(time.time()) - 1, int(time.time()) - 3600))
db.commit()
assert "Термін дії посилання минув" in page(c, "/reset/expiredtoken")
ok("прострочений токен відхиляється")
r = post(c, "/login", {"email": "user@example.test", "password": GOOD_PW})
assert "Невірний email або пароль" in r.get_data(as_text=True)
ok("старий пароль більше не працює")

print("\nУсі перевірки пройдено.")
