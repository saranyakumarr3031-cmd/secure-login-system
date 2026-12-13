import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

import pyotp
from flask import Flask, render_template, request, redirect, url_for, flash, session, abort
from flask_login import LoginManager, UserMixin, current_user, login_user, logout_user, login_required
from flask_wtf.csrf import CSRFProtect
from flask_bcrypt import Bcrypt
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from config import Config
from database import get_db, init_db, close_db

app = Flask(__name__, instance_relative_config=True)
app.config.from_object(Config)
os.makedirs(app.instance_path, exist_ok=True)

csrf = CSRFProtect(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please sign in to continue."
login_manager.login_message_category = "warning"
app.teardown_appcontext(close_db)

RESET_SALT = "secure-login-password-reset"

class User(UserMixin):
    def __init__(self, row):
        self.id = str(row["id"])
        self.name = row["name"]
        self.email = row["email"]
        self.password_hash = row["password_hash"]
        self.twofa_enabled = bool(row["twofa_enabled"])
        self.twofa_secret = row["twofa_secret"]

@login_manager.user_loader
def load_user(user_id):
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return User(row) if row else None

def record_activity(user_id, event, success, detail=""):
    db = get_db()
    db.execute(
        "INSERT INTO login_activity (user_id, event, success, detail, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, event, int(success), detail[:180], request.remote_addr or "unknown", utcnow())
    )
    db.commit()

def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def safe_next(target):
    if not target:
        return None
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/"):
        return None
    return target

def password_is_strong(password):
    return (len(password) >= 10 and re.search(r"[A-Z]", password)
            and re.search(r"[a-z]", password) and re.search(r"\d", password)
            and re.search(r"[^A-Za-z0-9]", password))

def auth_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        return view(*args, **kwargs)
    return wrapped

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not name or len(name) > 80:
            flash("Enter a name (maximum 80 characters).", "danger")
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Enter a valid email address.", "danger")
        elif not password_is_strong(password):
            flash("Use at least 10 characters with uppercase, lowercase, number and symbol.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        else:
            db = get_db()
            exists = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if exists:
                flash("An account with this email already exists.", "warning")
            else:
                password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
                db.execute("INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                           (name, email, password_hash, utcnow()))
                db.commit()
                user_id = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()["id"]
                record_activity(user_id, "Registration", True, "Account created")
                flash("Account created successfully. You can now sign in.", "success")
                return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        db = get_db()
        row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if row and row["locked_until"]:
            try:
                locked = datetime.fromisoformat(row["locked_until"])
                if locked > datetime.now(timezone.utc):
                    flash("Account temporarily locked. Try again later.", "danger")
                    record_activity(row["id"], "Login", False, "Temporary lockout")
                    return render_template("login.html")
            except ValueError:
                pass
        if not row or not bcrypt.check_password_hash(row["password_hash"], password):
            if row:
                attempts = row["failed_attempts"] + 1
                locked_until = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat() if attempts >= 5 else None
                db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                           (attempts, locked_until, row["id"]))
                db.commit()
                record_activity(row["id"], "Login", False, "Invalid credentials")
            else:
                record_activity(None, "Login", False, "Unknown account")
            flash("Email or password is incorrect.", "danger")
        elif row["twofa_enabled"]:
            session["pending_2fa_user"] = row["id"]
            session["pending_2fa_at"] = utcnow()
            return redirect(url_for("two_factor"))
        else:
            db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (row["id"],))
            db.commit()
            login_user(User(row), remember=False, fresh=True)
            session.permanent = True
            record_activity(row["id"], "Login", True, "Password authentication")
            return redirect(safe_next(request.args.get("next")) or url_for("dashboard"))
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    record_activity(current_user.id, "Logout", True, "User signed out")
    logout_user()
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("home"))

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        db = get_db()
        row = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        # Always show the same message to avoid account enumeration.
        if row:
            token = URLSafeTimedSerializer(app.config["SECRET_KEY"]).dumps(email, salt=RESET_SALT)
            expires = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
            db.execute("INSERT INTO password_reset_tokens (user_id, token_hash, expires_at, used) VALUES (?, ?, ?, 0)",
                       (row["id"], bcrypt.generate_password_hash(token).decode("utf-8"), expires))
            db.commit()
            reset_link = url_for("reset_password", token=token, _external=True)
            app.logger.warning("Password reset link (deliver through configured email service): %s", reset_link)
            if app.config["SHOW_RESET_LINKS"]:
                flash("Development reset link: " + reset_link, "info")
        flash("If that email is registered, password reset instructions have been generated.", "success")
    return render_template("forgot_password.html")

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    try:
        email = URLSafeTimedSerializer(app.config["SECRET_KEY"]).loads(token, salt=RESET_SALT, max_age=1800)
    except (BadSignature, SignatureExpired):
        flash("This reset link is invalid or expired. Request a new one.", "danger")
        return redirect(url_for("forgot_password"))
    db = get_db()
    row = db.execute("""SELECT prt.id AS token_id, prt.token_hash, prt.expires_at, prt.used, u.id AS user_id
                        FROM password_reset_tokens prt JOIN users u ON u.id = prt.user_id
                        WHERE u.email = ? ORDER BY prt.id DESC LIMIT 1""", (email,)).fetchone()
    if not row or row["used"] or not bcrypt.check_password_hash(row["token_hash"], token):
        flash("This reset link has already been used or is invalid.", "danger")
        return redirect(url_for("forgot_password"))
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not password_is_strong(password):
            flash("Use at least 10 characters with uppercase, lowercase, number and symbol.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        else:
            db.execute("UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
                       (bcrypt.generate_password_hash(password).decode("utf-8"), row["user_id"]))
            db.execute("UPDATE password_reset_tokens SET used = 1 WHERE id = ?", (row["token_id"],))
            db.commit()
            record_activity(row["user_id"], "Password reset", True, "Password changed using reset link")
            flash("Password updated. Please sign in.", "success")
            return redirect(url_for("login"))
    return render_template("reset_password.html")

@app.route("/dashboard")
@auth_required
def dashboard():
    db = get_db()
    total = db.execute("SELECT COUNT(*) AS n FROM login_activity WHERE user_id = ?", (current_user.id,)).fetchone()["n"]
    successful = db.execute("SELECT COUNT(*) AS n FROM login_activity WHERE user_id = ? AND success = 1", (current_user.id,)).fetchone()["n"]
    latest = db.execute("SELECT created_at FROM login_activity WHERE user_id = ? ORDER BY id DESC LIMIT 1", (current_user.id,)).fetchone()
    return render_template("dashboard.html", total=total, successful=successful, latest=latest["created_at"] if latest else "—")

@app.route("/profile", methods=["GET", "POST"])
@auth_required
def profile():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name or len(name) > 80:
            flash("Name is required and must be under 80 characters.", "danger")
        else:
            db = get_db()
            db.execute("UPDATE users SET name = ? WHERE id = ?", (name, current_user.id))
            db.commit()
            flash("Profile updated.", "success")
            return redirect(url_for("profile"))
    return render_template("profile.html")

@app.route("/change-password", methods=["GET", "POST"])
@auth_required
def change_password():
    if request.method == "POST":
        old = request.form.get("old_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        db = get_db()
        row = db.execute("SELECT password_hash FROM users WHERE id = ?", (current_user.id,)).fetchone()
        if not bcrypt.check_password_hash(row["password_hash"], old):
            flash("Current password is incorrect.", "danger")
        elif not password_is_strong(new):
            flash("New password must be 10+ characters with uppercase, lowercase, number and symbol.", "danger")
        elif new != confirm:
            flash("New passwords do not match.", "danger")
        else:
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (bcrypt.generate_password_hash(new).decode("utf-8"), current_user.id))
            db.commit()
            record_activity(current_user.id, "Password changed", True, "Changed from account settings")
            flash("Password changed successfully.", "success")
            return redirect(url_for("change_password"))
    return render_template("change_password.html")

@app.route("/two-factor", methods=["GET", "POST"])
def two_factor():
    pending_id = session.get("pending_2fa_user")
    if pending_id:
        if request.method == "POST":
            code = request.form.get("code", "").strip()
            db = get_db()
            row = db.execute("SELECT * FROM users WHERE id = ?", (pending_id,)).fetchone()
            if row and row["twofa_secret"] and pyotp.TOTP(row["twofa_secret"]).verify(code, valid_window=1):
                session.pop("pending_2fa_user", None)
                session.pop("pending_2fa_at", None)
                login_user(User(row), fresh=True)
                session.permanent = True
                record_activity(row["id"], "Login", True, "Password and 2FA authentication")
                return redirect(url_for("dashboard"))
            flash("Invalid verification code.", "danger")
        return render_template("two_factor.html", mode="verify", secret=None, provisioning_uri=None)
    if not current_user.is_authenticated:
        return redirect(url_for("login"))
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (current_user.id,)).fetchone()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "enable":
            secret = pyotp.random_base32()
            db.execute("UPDATE users SET twofa_secret = ? WHERE id = ?", (secret, current_user.id))
            db.commit()
            flash("Scan the authenticator setup key, then enter a current code to confirm.", "info")
        elif action == "confirm":
            secret = row["twofa_secret"]
            code = request.form.get("code", "").strip()
            if secret and pyotp.TOTP(secret).verify(code, valid_window=1):
                db.execute("UPDATE users SET twofa_enabled = 1 WHERE id = ?", (current_user.id,))
                db.commit()
                record_activity(current_user.id, "2FA enabled", True, "TOTP enabled")
                flash("Two-factor authentication is now enabled.", "success")
                return redirect(url_for("two_factor"))
            flash("Code not valid. Try again.", "danger")
        elif action == "disable":
            db.execute("UPDATE users SET twofa_enabled = 0, twofa_secret = NULL WHERE id = ?", (current_user.id,))
            db.commit()
            record_activity(current_user.id, "2FA disabled", True, "TOTP disabled")
            flash("Two-factor authentication disabled.", "success")
            return redirect(url_for("two_factor"))
        row = db.execute("SELECT * FROM users WHERE id = ?", (current_user.id,)).fetchone()
    secret = row["twofa_secret"]
    uri = pyotp.TOTP(secret).provisioning_uri(name=current_user.email, issuer_name="Secure Login System") if secret else None
    return render_template("two_factor.html", mode="manage", secret=secret, provisioning_uri=uri)

@app.route("/login-activity")
@auth_required
def login_activity():
    rows = get_db().execute("SELECT event, success, detail, ip_address, created_at FROM login_activity WHERE user_id = ? ORDER BY id DESC LIMIT 100",
                            (current_user.id,)).fetchall()
    return render_template("login_activity.html", activities=rows)

@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message="The request could not be processed. Refresh and try again."), 400

@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="The page you requested could not be found."), 404

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=app.config["DEBUG"])
