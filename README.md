# Secure Login System

A Flask-based multi-page authentication demo with password hashing, CSRF protection, session controls, login history, account lockout, password reset tokens, and optional TOTP 2FA.

## Pages (10 separate routes)

| Page | Route |
|---|---|
| Home | `/` |
| Register | `/register` |
| Login | `/login` |
| Forgot password | `/forgot-password` |
| Reset password | `/reset-password/<token>` |
| Dashboard | `/dashboard` |
| Profile | `/profile` |
| Change password | `/change-password` |
| Two-factor authentication | `/two-factor` |
| Login activity | `/login-activity` |

## Run locally (Windows PowerShell)

```powershell
py -3.12 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python app.py
```

Open `http://127.0.0.1:5000`. For a local demo, reset links are written to the Flask terminal log and shown in the flash message when `SHOW_RESET_LINKS=1`. Do not enable this in production.

## Password reset delivery

The reset flow creates a random, time-limited, single-use token and logs the reset URL to the server log. This project does not include an SMTP provider or send email automatically. For a real deployment, connect a transactional email provider and send the generated URL privately to the account owner. Never expose reset links in production UI or logs.

## 2FA

The app uses TOTP (RFC 6238), compatible with authenticator apps. Enable 2FA from the signed-in account's Two-factor page, add the displayed secret to an authenticator app, then enter the current 6-digit code to confirm. The setup secret is shown only during account setup; treat it like a password.

## GitHub

```powershell
git init
git add .
git commit -m "Build secure login system"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
git push -u origin main
```

Do not commit `.env`, secrets, or the SQLite database.

## Render deployment

1. Push the project to GitHub.
2. In Render, choose **New + → Blueprint** and select the repository (or create a Web Service with the same build/start commands).
3. The included `render.yaml` uses `pip install -r requirements.txt` and `gunicorn app:app`.
4. It creates a persistent disk at `/var/data` and stores SQLite there. Persistent disks require a paid Render plan; if your plan does not support disks, use a managed PostgreSQL database instead.
5. Confirm `SECRET_KEY` is generated, `COOKIE_SECURE=1`, and `SHOW_RESET_LINKS=0`.
6. Deploy and test registration, login, dashboard, logout and 2FA over HTTPS.

## Security notes / production hardening

- Passwords are hashed with bcrypt; SQL uses parameterized statements; Flask-WTF CSRF protection is enabled.
- Login is locked for 10 minutes after five failed attempts. This basic per-account throttle should be supplemented with reverse-proxy/IP rate limiting for public production use.
- Reset token is signed, expires after 30 minutes, stored hashed and single-use. Email delivery must be integrated before real-world use.
- TOTP secret is stored in the database. For higher assurance, encrypt secrets at rest and add recovery codes.
- SQLite is suitable for a small demo. For multiple instances or higher traffic, use PostgreSQL.
- Set a unique, high-entropy `SECRET_KEY`; keep HTTPS enabled; do not run Flask debug mode in production.
- Session records are managed by Flask's signed session cookie and Flask-Login; this project does not maintain a separate server-side session table.
- Configure backups and monitoring before production use.
