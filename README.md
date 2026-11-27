# Лабораторна робота 6 — Безпечна система управління обліковими записами

Вебзастосунок на **Python + Flask + SQLite**: реєстрація з політикою паролів і CAPTCHA, активація
через email, захист від brute force з журналом для адміністратора, 2FA (TOTP), вхід через
Google (OpenID Connect), відновлення пароля та RBAC (ролі `user` / `admin`).

## Запуск

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
copy .env.example .env          # за потреби заповнити SMTP / OIDC
.venv\Scripts\flask --app app create-admin    # створити адміністратора (запитає email і пароль)
.venv\Scripts\python app.py     # http://localhost:5000
```

Автотест усіх сценаріїв: `.venv\Scripts\python test_app.py`

> Відкривайте саме `http://localhost:5000` (не 127.0.0.1) — з цієї адреси формуються посилання в листах
> і redirect URI для Google.

### Пошта
Без налаштувань листи потрапляють у **локальну скриньку** `/dev/mailbox` (кнопка «Пошта (dev)» у меню)
і дублюються в консоль. Для справжніх листів заповніть `SMTP_*` у `.env`
— наприклад, Gmail з App password.

### Вхід через Google (OIDC)
1. https://console.cloud.google.com → створіть проєкт → *APIs & Services → OAuth consent screen*
   (External, додайте свій email у Test users).
2. *Credentials → Create credentials → OAuth client ID → Web application*.
3. Authorized redirect URI: `http://localhost:5000/auth/oidc/callback`.
4. Скопіюйте Client ID і Client secret у `.env` (`OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`), перезапустіть застосунок.

## Як реалізовано кожне завдання

| № | Завдання | Реалізація |
|---|----------|------------|
| 1 | Реєстрація/вхід, політика паролів, хешування | `security.py`: ≥8 символів, великі й малі літери, цифра, спецсимвол; додатково — список поширених паролів, заборона email/імені в паролі, індикатор сили пароля (JS). Хешування **scrypt** (N=2¹⁷, r=8, p=1, сіль 16 байт, рекомендація OWASP). Вхід — повторне обчислення хешу з тією ж сіллю і порівняння `hmac.compare_digest`. Вихід — POST `/logout`. |
| 2 | CAPTCHA | `captcha.py`: власна CAPTCHA — символи намальовані векторними лініями (у SVG немає тексту відповіді), випадкові поворот/масштаб/хвиля/шум. Відповідь зберігається на сервері як HMAC, одноразова, діє 5 хв. Додатково honeypot-поле. |
| 3 | Активація через email | Токен `secrets.token_urlsafe(32)`, у БД лише SHA-256 токена, одноразовий, діє 24 год. Статус у профілі + повторне надсилання (не частіше разу на хвилину). |
| 4 | Brute force, журнал, блокування | 5 невдалих спроб → блокування на 15 хв (налаштовується). Ліміт невдалих спроб з однієї IP. Журнал `login_log`: час, email, IP, User-Agent, спосіб, результат. Адмін: зведення «хто скільки разів намагався увійти», блокування/розблокування. |
| 5 | 2FA | TOTP (RFC 6238, pyotp): QR-код для Google/Microsoft Authenticator, ввімкнення з підтвердженням кодом, вимкнення лише з кодом. Захист від повторного використання коду; невірні коди рахуються в ліміт brute force. |
| 6 | OpenID Connect | Google, Authorization Code Flow + **PKCE**, перевірка `state`, `nonce`, `iss`, `aud`, `exp`, `email_verified`. Реалізовано вручну без бібліотек OAuth. Прив'язка до існуючого акаунта з тим самим email. Якщо ввімкнена 2FA — після Google теж запитується код. |
| 7 | Відновлення пароля | Однакова відповідь для існуючих і неіснуючих email (захист від енумерації), токен дійсний 30 хв, одноразовий; після зміни — всі інші сесії стають недійсними, лист-сповіщення. |
| RBAC | Ролі | Декоратор `role_required("admin")`; користувач бачить лише власний профіль та історію входів, на адмін-сторінках отримує 403. |

Додатково: CSRF-токени на всіх формах, нова сесія після входу (захист від session fixation),
cookie `HttpOnly` + `SameSite=Lax`, тайм-аут сесії 30 хв, заголовки CSP / X-Frame-Options /
Referrer-Policy: no-referrer (токени з URL не витікають), однаковий час відповіді для неіснуючих
email.
