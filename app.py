"""
app.py — FraudLens Flask backend.

Architecture:
    User -> Frontend (HTML/CSS/JS) -> Flask -> MySQL / ML model -> JSON/HTML -> Frontend

Database: MySQL (fraudlens database, users table)

Run:
    python app.py
"""

import io
import json
import html
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta
from functools import wraps
from dotenv import load_dotenv
load_dotenv()

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

# Heavy libraries (joblib, pandas, sklearn, cv2) are imported lazily
# within the route handlers or helpers to avoid blocking app startup.
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, send_file, flash, render_template_string,
    send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# MySQL database module
from db import (
    check_user_by_email, create_user, get_user_by_id, get_all_users,
    save_sms_scan, save_link_scan, save_qr_scan,
    save_email_scan, save_file_scan,
    get_scan_history, get_scan_stats, get_admin_scan_records,
    DatabaseUnavailableError,
    ensure_password_reset_tokens_table, create_password_reset_token,
    get_password_reset_token_record, mark_password_reset_token_used,
    update_user_password
)

# ---------------------------------------------------------------------------
# App configuration
# ---------------------------------------------------------------------------
app = Flask(__name__)

# In production, set FLASK_SECRET_KEY as a real environment variable.
# Falling back to a random key means sessions reset each restart — fine
# for a dev/demo project, but call this out clearly.
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24).hex())
ADMIN_USER_ID = os.environ.get("ADMIN_USER_ID", "").strip()
if ADMIN_USER_ID and not ADMIN_USER_ID.isdecimal():
    app.logger.error("ADMIN_USER_ID must be the numeric id of an existing users row.")

app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024  # 15 MB upload limit

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model", "sms_model.pkl")
VECTORIZER_PATH = os.path.join(BASE_DIR, "model", "vectorizer.pkl")

# Models are loaded lazily on first SMS-detection request to avoid
# blocking startup when sklearn/scipy imports are heavy or missing.
sms_model = None
sms_vectorizer = None
_models_load_attempted = False

def ensure_models_loaded():
    """Attempt to load the ML model and vectorizer once. If loading
    fails, leave sms_model/sms_vectorizer as None so the app falls back
    to rule-based analysis.
    """
    global sms_model, sms_vectorizer, _models_load_attempted
    if _models_load_attempted:
        return
    _models_load_attempted = True

    if not os.path.exists(MODEL_PATH) or not os.path.exists(VECTORIZER_PATH):
        app.logger.warning("Model files not found; using rule-based fallback.")
        return

    try:
        import joblib
        sms_model = joblib.load(MODEL_PATH)
        sms_vectorizer = joblib.load(VECTORIZER_PATH)
        app.logger.info("[FraudLens] SMS model loaded successfully.")
    except Exception:
        app.logger.exception("Could not load SMS model; falling back to rules.")
        sms_model = None
        sms_vectorizer = None

# Database initialization removed — MySQL connection is handled per-request.
# See db.py for database functions.

APP_BASE_URL = (os.environ.get("APP_BASE_URL") or "http://127.0.0.1:5000").rstrip("/")

BREVO_REQUIRED_ENV = ("BREVO_API_KEY", "BREVO_SENDER_EMAIL", "BREVO_SENDER_NAME", "APP_BASE_URL")


def missing_brevo_config():
    """Names (never values) of required Brevo/app variables that are unset."""
    return [name for name in BREVO_REQUIRED_ENV if not os.environ.get(name)]


if missing_brevo_config():
    app.logger.error("Missing environment variables: %s", ", ".join(missing_brevo_config()))


def ensure_password_reset_table():
    try:
        ensure_password_reset_tokens_table()
    except DatabaseUnavailableError as exc:
        app.logger.warning("Password reset table unavailable: %s", exc)


def send_brevo_email(to_email, subject, html_content, text_content=None, reply_to=None):
    if requests is None:
        app.logger.error("Brevo email not sent: requests dependency is unavailable.")
        return False

    api_key = (os.environ.get("BREVO_API_KEY") or "").strip().strip('"').strip("'").strip()
    sender_email = os.environ.get("BREVO_SENDER_EMAIL")
    sender_name = os.environ.get("BREVO_SENDER_NAME")
    required_variables = {
        "BREVO_API_KEY": api_key,
        "BREVO_SENDER_EMAIL": sender_email,
        "BREVO_SENDER_NAME": sender_name,
    }
    missing_variables = [name for name, value in required_variables.items() if not value]
    if missing_variables:
        app.logger.error(
            "Brevo email not sent: missing configuration variables: %s",
            ", ".join(missing_variables),
        )
        return False

    if not to_email:
        app.logger.error("Brevo email not sent: recipient email is missing.")
        return False

    payload = {
        "sender": {"name": sender_name, "email": sender_email},
        "to": [{"email": to_email}],
        "subject": subject,
        "htmlContent": html_content,
        "textContent": text_content or "FraudLens email"
    }
    if reply_to:
        payload["replyTo"] = {"email": reply_to}

    try:
        response = requests.post(
            "https://api.brevo.com/v3/smtp/email",
            headers={
                "api-key": api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json=payload,
            timeout=15,
        )
        status_code = response.status_code
        if status_code in (200, 201, 202):
            app.logger.info(
                "Brevo email sent successfully to %s; status=%s",
                to_email,
                status_code,
            )
            return True

        brevo_code = brevo_message = None
        try:
            error_body = response.json()
            if isinstance(error_body, dict):
                brevo_code = error_body.get("code")
                brevo_message = error_body.get("message")
        except ValueError:
            pass
        reasons = {
            400: "invalid request/data or unvalidated sender",
            401: "invalid API key",
            403: "permission/sender or IP not allowed",
            429: "rate limited",
        }
        if api_key.startswith("xkeysib-"):
            key_type = "v3 API key format"
        elif api_key.startswith("xsmtpsib-"):
            key_type = "SMTP key (wrong type, need API key)"
        else:
            key_type = "unrecognised format"
        app.logger.error(
            "Brevo request failed: status=%s brevo_message=%s brevo_code=%s key_type=%s key_length=%s reason=%s",
            status_code,
            brevo_message,
            brevo_code,
            key_type,
            len(api_key),
            reasons.get(status_code, "Brevo server error" if status_code >= 500 else "unexpected response"),
        )
        return False
    except requests.RequestException as exc:
        app.logger.warning(
            "Brevo email request failed for %s: %s",
            to_email,
            exc.__class__.__name__,
        )
        return False


def send_welcome_email(user_name, user_email):
    if not user_email:
        return False
    subject = "Welcome to FraudLens"
    display_name = html.escape(user_name or "there", quote=True)
    app_url = "https://fraudlens-5wb0.onrender.com/"
    html_content = f"""
        <!doctype html>
        <html lang="en">
            <head>
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
                <title>Welcome to FraudLens</title>
            </head>
            <body style="margin: 0; padding: 0; background-color: #f3f6f8; color: #24313b; font-family: Arial, Helvetica, sans-serif; line-height: 1.6;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color: #f3f6f8;">
                    <tr>
                        <td align="center" style="padding: 32px 16px;">
                            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width: 600px; background-color: #ffffff; border: 1px solid #e1e8ec;">
                                <tr>
                                    <td style="padding: 22px 32px; background-color: #123b46; color: #ffffff; font-size: 20px; font-weight: bold;">FraudLens</td>
                                </tr>
                                <tr>
                                    <td style="padding: 32px; font-size: 16px;">
                                        <h1 style="margin: 0 0 20px; color: #173b45; font-size: 25px; line-height: 1.3;">Welcome to FraudLens, {display_name}!</h1>
                                        <p style="margin: 0 0 16px;">Your FraudLens account was successfully created.</p>
                                        <p style="margin: 0 0 24px;">You can now use FraudLens to check suspicious messages, links, and QR codes with confidence.</p>
                                        <p style="margin: 0 0 8px; color: #173b45; font-size: 18px; font-weight: bold;">Explore FraudLens</p>
                                        <p style="margin: 0 0 20px;">You can now visit FraudLens to explore the application and its features.</p>
                                        <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin: 0 0 24px;">
                                            <tr>
                                                <td align="center" bgcolor="#167c80" style="border-radius: 4px;">
                                                    <a href="{app_url}" target="_blank" style="display: inline-block; padding: 12px 22px; color: #ffffff; font-size: 16px; font-weight: bold; text-decoration: none;">Open FraudLens</a>
                                                </td>
                                            </tr>
                                        </table>
                                        <p style="margin: 0 0 24px; font-size: 14px;">Or open: <a href="{app_url}" style="color: #126b72; word-break: break-all;">{app_url}</a></p>
                                        <p style="margin: 0 0 24px; color: #64727a; font-size: 13px;">FraudLens - AI Powered Scam Detection System 2026</p>
                                        <p style="margin: 0;">Regards,<br>FraudLens</p>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>
                </table>
            </body>
    </html>
    """
    text_content = (
        f"Welcome to FraudLens, {user_name or 'there'}!\n\n"
        "Your FraudLens account was successfully created.\n\n"
        "You can now use FraudLens to check suspicious messages, links, and QR codes with confidence.\n\n"
        "Explore FraudLens\n"
        "You can now visit FraudLens to explore the application and its features.\n\n"
        f"Visit FraudLens: {app_url}\n\n"
        "FraudLens - AI Powered Scam Detection System 2026\n\n"
        "Regards,\nFraudLens"
    )
    return send_brevo_email(user_email, subject, html_content, text_content=text_content)


def send_password_reset_email(user_name, user_email, raw_token):
    if not user_email or not raw_token:
        return False
    expires_at = datetime.utcnow() + timedelta(minutes=30)
    reset_url = f"{APP_BASE_URL}{url_for('reset_password', token=raw_token)}"
    subject = "Reset your FraudLens password"
    display_name = user_name or "there"
    html = f"""
    <html>
      <body style="font-family: Arial, sans-serif; color: #111827; line-height: 1.6; background: #f8fafc; padding: 24px;">
        <div style="max-width: 560px; margin: 0 auto; background: #ffffff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 28px;">
          <h2 style="margin-top: 0; color: #0f172a;">Hello {display_name},</h2>
          <p>We received a request to reset your FraudLens password.</p>
          <p><a href=\"{reset_url}\" style=\"display: inline-block; background: #2563eb; color: #ffffff; text-decoration: none; padding: 12px 18px; border-radius: 8px; font-weight: bold;\">Reset Password</a></p>
          <p>This link will expire at {expires_at.strftime('%Y-%m-%d %H:%M UTC')}.</p>
          <p>If you did not request a password reset, you can safely ignore this email and your current password will remain unchanged.</p>
          <p style="margin-top: 20px; color: #475569;">FraudLens - AI Powered Scam Detection System 2026</p>
        </div>
      </body>
    </html>
    """
    return send_brevo_email(user_email, subject, html, text_content=f"Hello {display_name},\n\nReset your FraudLens password here: {reset_url}\n\nThis link expires at {expires_at.strftime('%Y-%m-%d %H:%M UTC')}. If you did not request this, ignore this email.")


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def login_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped


def admin_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if not is_admin_user(session.get("user_id")):
            flash("You don't have permission to view that page.", "error")
            return redirect(url_for("dashboard"))
        return view_func(*args, **kwargs)
    return wrapped


def is_admin_user(user_id):
    """Check the authenticated database user against the configured admin ID."""
    if not ADMIN_USER_ID:
        return False
    try:
        return int(user_id) == int(ADMIN_USER_ID)
    except (TypeError, ValueError):
        return False


def current_user_from_session():
    """Get current user info from Flask session.
    
    When MySQL is set up, replace this with a database query.
    """
    if "user_id" not in session:
        return None
    return {
        "id": session.get("user_id"),
        "full_name": session.get("full_name", ""),
        "email": session.get("email", ""),
        "is_admin": is_admin_user(session.get("user_id")),
        "created_at": session.get("created_at", "")
    }


# ---------------------------------------------------------------------------
# Page routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/contact", methods=["GET", "POST"])
def contact():
    form_data = {"name": "", "email": "", "subject": "", "message": ""}
    status_message = None
    status_type = None
    rating_csrf_token = session.get("rating_csrf_token")
    if not rating_csrf_token:
        rating_csrf_token = secrets.token_urlsafe(32)
        session["rating_csrf_token"] = rating_csrf_token

    if request.method == "POST":
        is_json_request = request.is_json or "application/json" in request.headers.get("Accept", "")
        json_body = request.get_json(silent=True) if request.is_json else None
        source = json_body if isinstance(json_body, dict) else request.form
        form_data = {
            key: (source.get(key) if isinstance(source.get(key), str) else "").strip()
            for key in ("name", "email", "subject", "message")
        }
        name = form_data["name"]
        email_address = form_data["email"]
        subject = form_data["subject"]
        message = form_data["message"]

        email_is_valid = (
            len(email_address) <= 254
            and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email_address) is not None
        )
        has_header_newline = any(
            "\r" in value or "\n" in value
            for value in (name, email_address, subject)
        )
        if (
            not name or len(name) > 100
            or not email_is_valid
            or not subject or len(subject) > 160
            or not message or len(message) > 5000
            or has_header_newline
        ):
            app.logger.warning("Contact form validation failed: required or invalid fields received.")
            status_message = "Please complete all fields with valid information and try again."
            status_type = "error"
            if is_json_request:
                return jsonify(success=False, message=status_message), 400
            return render_template(
                "contact.html", form_data=form_data,
                status_message=status_message, status_type=status_type,
                user=current_user_from_session(), rating_csrf_token=rating_csrf_token
            ), 400

        missing_config = missing_brevo_config()
        if missing_config and is_json_request:
            app.logger.error("Contact email not sent; missing configuration: %s", ", ".join(missing_config))
            return jsonify(success=False, message="The contact service is not configured. Please try again later."), 503

        submitted_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
        email_subject = f"FraudLens Contact: {subject}"
        safe_name = html.escape(name)
        safe_email = html.escape(email_address)
        safe_subject = html.escape(subject)
        safe_message = html.escape(message)
        email_html = f"""
        <html><body style="font-family:Arial,sans-serif;color:#1f2733;line-height:1.6">
          <h2>New FraudLens contact message</h2>
          <p><strong>Name:</strong> {safe_name}</p>
          <p><strong>Email:</strong> {safe_email}</p>
          <p><strong>Subject:</strong> {safe_subject}</p>
          <p><strong>Message:</strong></p>
          <p style="white-space:pre-wrap">{safe_message}</p>
          <p><strong>Submitted:</strong> {submitted_at}</p>
        </body></html>
        """
        email_text = (
            f"Name: {name}\nEmail: {email_address}\nSubject: {subject}\n\n"
            f"Message:\n{message}\n\nSubmitted: {submitted_at}"
        )
        try:
            sent = send_brevo_email(
                "fraudlensdetector@gmail.com", email_subject, email_html,
                text_content=email_text, reply_to=email_address
            )
        except Exception:
            app.logger.exception("Contact message email could not be sent.")
            sent = False

        if sent:
            app.logger.info("Contact email sent successfully to fraudlensdetector@gmail.com.")
            form_data = {"name": "", "email": "", "subject": "", "message": ""}
            status_message = "Message sent successfully! Thank you for contacting FraudLens. We'll get back to you as soon as possible."
            status_type = "success"
            if is_json_request:
                return jsonify(success=True, message=status_message), 200
        else:
            app.logger.error("Brevo request failed for contact submission.")
            status_message = "Unable to send your message right now. Please try again later."
            status_type = "error"
            if is_json_request:
                return jsonify(success=False, message=status_message), 503

    return render_template(
        "contact.html", form_data=form_data,
        status_message=status_message, status_type=status_type,
        user=current_user_from_session(), rating_csrf_token=rating_csrf_token
    )


@app.route("/api/submit-rating", methods=["POST"])
def submit_rating():
    csrf_token = session.get("rating_csrf_token", "")
    submitted_token = request.headers.get("X-CSRF-Token", "")
    if not csrf_token or not hmac.compare_digest(csrf_token, submitted_token):
        return jsonify(success=False, message="Please refresh the page and try again."), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(success=False, message="Please select a rating from 1 to 5 stars."), 400

    rating = data.get("rating")
    if type(rating) is not int or not 1 <= rating <= 5:
        return jsonify(success=False, message="Please select a rating from 1 to 5 stars."), 400

    user = current_user_from_session()
    if user:
        user_name = (user.get("full_name") or "").strip() or "Anonymous"
        user_email = (user.get("email") or "").strip() or "Not available"
    else:
        user_name = "Anonymous"
        user_email = "Not available"

    stars = "⭐" * rating + "☆" * (5 - rating)
    submitted_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    email_subject = f"New FraudLens Rating — {rating}/5 Stars"
    email_text = (
        "New FraudLens App Rating Received\n\n"
        f"Rating: {rating}/5 stars ({stars})\n"
        f"Submitted By: {user_name}\n"
        f"User Email: {user_email}\n"
        f"Submitted At: {submitted_at}"
    )
    safe_user_name = html.escape(user_name)
    safe_user_email = html.escape(user_email)
    email_html = f"""
    <html><body style="font-family:Arial,sans-serif;color:#1f2733;line-height:1.6">
      <h2>New FraudLens App Rating Received</h2>
    <p><strong>Rating:</strong> {rating}/5 stars ({stars})</p>
      <p><strong>Submitted By:</strong> {safe_user_name}</p>
      <p><strong>User Email:</strong> {safe_user_email}</p>
      <p><strong>Submitted At:</strong> {submitted_at}</p>
    </body></html>
    """
    try:
        sent = send_brevo_email(
            "fraudlensdetector@gmail.com", email_subject, email_html,
            text_content=email_text
        )
    except Exception:
        app.logger.exception("App rating notification could not be sent.")
        sent = False

    if not sent:
        return jsonify(success=False, message="We couldn't send your rating right now. Please try again."), 503
    return jsonify(success=True, message="Thank you for rating FraudLens!"), 200


FORGOT_PASSWORD_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Forgot Password — FraudLens</title>
  <link rel="icon" href="{{ url_for('static', filename='images/logo.png') }}">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css" rel="stylesheet">
  <link href="{{ url_for('static', filename='css/style.css') }}" rel="stylesheet">
</head>
<body>
<div class="auth-shell">
  <div class="auth-side-panel">
    <div class="scan-ring r1"></div>
    <div class="scan-ring r2"></div>
    <div class="scan-ring r3"></div>
    <div class="scan-sweep"></div>
    <div class="fl-brand" style="position:relative; z-index:2;">
      <img src="{{ url_for('static', filename='images/logo.png') }}" alt="FraudLens Logo" class="fl-logo-img">
      <div class="fl-logo-fallback" style="background:#fff;">FL</div>
      <div class="fl-brand-text">
        <span class="fl-brand-name" style="color:#fff;">FraudLens</span>
        <span class="fl-brand-sub" style="color:rgba(255,255,255,0.7);">AI Powered Scam Detection</span>
      </div>
    </div>
    <div style="position:relative; z-index:2; max-width:420px;">
      <h1 style="color:#fff; font-size:2.1rem; margin-bottom:1rem;">Reset access securely.</h1>
      <p style="color:rgba(255,255,255,0.78); font-size:0.95rem;">Enter your email and we’ll send a secure link to help you choose a new password.</p>
    </div>
    <p style="position:relative; z-index:2; color:rgba(255,255,255,0.55); font-size:0.8rem; margin:0;">
      FraudLens - AI Powered Scam Detection System 2026
    </p>
  </div>
  <div class="auth-form-panel">
    <div class="auth-card">
      <div class="auth-header">
        <h2 style="font-size:1.5rem;">Forgot your password?</h2>
        <p class="auth-tagline">We’ll send a reset link to your registered email.</p>
      </div>
      {% if message %}
      <div class="alert alert-info mt-2 mb-3" role="alert">{{ message }}</div>
      {% endif %}
      {% if error %}
      <div class="alert alert-danger mt-2 mb-3" role="alert">{{ error }}</div>
      {% endif %}
      <form method="POST" action="{{ url_for('forgot_password') }}" novalidate>
        <div class="mb-3">
          <label for="emailInput" class="form-label">Email address</label>
          <input type="email" class="form-control" id="emailInput" name="email" placeholder="you@example.com" autocomplete="email" required>
        </div>
        <button type="submit" class="btn btn-primary w-100 btn-lg-touch">
          <i class="bi bi-send me-1"></i> Send Reset Link
        </button>
      </form>
      <p class="auth-footnote mt-3">
        Back to <a href="{{ url_for('login') }}" class="text-accent fw-semibold">Login</a>
      </p>
    </div>
  </div>
</div>
</body>
</html>
"""

RESET_PASSWORD_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Reset Password — FraudLens</title>
  <link rel="icon" href="{{ url_for('static', filename='images/logo.png') }}">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css" rel="stylesheet">
  <link href="{{ url_for('static', filename='css/style.css') }}" rel="stylesheet">
</head>
<body>
<div class="auth-shell">
  <div class="auth-side-panel">
    <div class="scan-ring r1"></div>
    <div class="scan-ring r2"></div>
    <div class="scan-ring r3"></div>
    <div class="scan-sweep"></div>
    <div class="fl-brand" style="position:relative; z-index:2;">
      <img src="{{ url_for('static', filename='images/logo.png') }}" alt="FraudLens Logo" class="fl-logo-img">
      <div class="fl-logo-fallback" style="background:#fff;">FL</div>
      <div class="fl-brand-text">
        <span class="fl-brand-name" style="color:#fff;">FraudLens</span>
        <span class="fl-brand-sub" style="color:rgba(255,255,255,0.7);">AI Powered Scam Detection</span>
      </div>
    </div>
    <div style="position:relative; z-index:2; max-width:420px;">
      <h1 style="color:#fff; font-size:2.1rem; margin-bottom:1rem;">Choose a new password.</h1>
      <p style="color:rgba(255,255,255,0.78); font-size:0.95rem;">Make it strong and unique to keep your account secure.</p>
    </div>
    <p style="position:relative; z-index:2; color:rgba(255,255,255,0.55); font-size:0.8rem; margin:0;">
      FraudLens - AI Powered Scam Detection System 2026
    </p>
  </div>
  <div class="auth-form-panel">
    <div class="auth-card">
      <div class="auth-header">
        <h2 style="font-size:1.5rem;">Set a new password</h2>
      </div>
      {% if success %}
      <div class="alert alert-success mt-2 mb-3" role="alert">{{ success }}</div>
      <a href="{{ url_for('login') }}" class="btn btn-primary w-100 btn-lg-touch">Go to Login</a>
      {% else %}
      {% if error %}
      <div class="alert alert-danger mt-2 mb-3" role="alert">{{ error }}</div>
      {% endif %}
      <form method="POST" action="{{ url_for('reset_password', token=token) }}" novalidate>
        <div class="mb-3">
          <label for="newPassword" class="form-label">New password</label>
          <input type="password" class="form-control" id="newPassword" name="new_password" placeholder="At least 8 characters" autocomplete="new-password" required>
        </div>
        <div class="mb-3">
          <label for="confirmPassword" class="form-label">Confirm new password</label>
          <input type="password" class="form-control" id="confirmPassword" name="confirm_password" placeholder="Re-enter your new password" autocomplete="new-password" required>
        </div>
        <button type="submit" class="btn btn-primary w-100 btn-lg-touch">
          <i class="bi bi-shield-lock me-1"></i> Update Password
        </button>
      </form>
      {% endif %}
      <p class="auth-footnote mt-3">
        Back to <a href="{{ url_for('login') }}" class="text-accent fw-semibold">Login</a>
      </p>
    </div>
  </div>
</div>
</body>
</html>
"""


@app.route("/login", methods=["GET"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/register", methods=["GET"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("register.html")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "GET":
        return render_template_string(FORGOT_PASSWORD_TEMPLATE)

    email = (request.form.get("email") or "").strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        return render_template_string(FORGOT_PASSWORD_TEMPLATE, error="Please enter a valid email address."), 400

    ensure_password_reset_table()

    try:
        user = check_user_by_email(email)
    except DatabaseUnavailableError as exc:
        app.logger.error("MySQL unavailable during password reset request: %s", exc)
        return render_template_string(
            FORGOT_PASSWORD_TEMPLATE,
            error="We couldn't reach the database right now. Please try again in a moment."
        ), 503

    if user:
        try:
            raw_token = secrets.token_urlsafe(32)
            expires_at = datetime.utcnow() + timedelta(minutes=30)
            if not create_password_reset_token(user["id"], raw_token, expires_at.strftime("%Y-%m-%d %H:%M:%S")):
                app.logger.warning("Password reset token could not be stored for user_id=%s", user["id"])
            else:
                send_password_reset_email(user.get("full_name"), user.get("email"), raw_token)
        except Exception as exc:  # pragma: no cover
            app.logger.warning("Password reset email processing failed for %s: %s", email, exc)

    return render_template_string(
        FORGOT_PASSWORD_TEMPLATE,
        message="If an account exists for this email, a password reset link has been sent."
    )


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    if request.method == "GET":
        return render_template_string(RESET_PASSWORD_TEMPLATE, token=token)

    new_password = request.form.get("new_password") or ""
    confirm_password = request.form.get("confirm_password") or ""

    if len(new_password) < 8:
        return render_template_string(RESET_PASSWORD_TEMPLATE, token=token, error="Password must be at least 8 characters."), 400
    if new_password != confirm_password:
        return render_template_string(RESET_PASSWORD_TEMPLATE, token=token, error="Passwords do not match."), 400

    record = get_password_reset_token_record(token)
    if not record:
        return render_template_string(RESET_PASSWORD_TEMPLATE, token=token, error="This password reset link is invalid or has expired."), 400
    if record.get("used"):
        return render_template_string(RESET_PASSWORD_TEMPLATE, token=token, error="This password reset link has already been used."), 400

    expires_at = record.get("expires_at")
    if isinstance(expires_at, str):
        expires_at = datetime.strptime(expires_at, "%Y-%m-%d %H:%M:%S")
    if expires_at < datetime.utcnow():
        return render_template_string(RESET_PASSWORD_TEMPLATE, token=token, error="This password reset link has expired."), 400

    password_hash = generate_password_hash(new_password, method="pbkdf2:sha256")
    try:
        if not update_user_password(record["user_id"], password_hash):
            return render_template_string(RESET_PASSWORD_TEMPLATE, token=token, error="Could not update your password. Please try again."), 500
        if not mark_password_reset_token_used(token):
            app.logger.warning("Password reset token could not be invalidated for user_id=%s", record["user_id"])
    except DatabaseUnavailableError as exc:
        app.logger.error("MySQL unavailable while resetting password: %s", exc)
        return render_template_string(RESET_PASSWORD_TEMPLATE, token=token, error="We couldn't reach the database right now. Please try again in a moment."), 503

    return render_template_string(
        RESET_PASSWORD_TEMPLATE,
        success="Your password has been updated successfully. You can now log in with your new password.",
        token=token
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user_from_session()
    stats = get_scan_stats(user["id"])
    recent = get_scan_history(user["id"])
    return render_template(
        "dashboard.html", user=user, is_admin=is_admin_user(user["id"]),
        stats=stats, recent=recent
    )


@app.route("/sms_detector")
@login_required
def sms_detector():
    user = current_user_from_session()
    return render_template("sms_detector.html", user=user)


@app.route("/link_checker")
@login_required
def link_checker():
    user = current_user_from_session()
    return render_template("link_checker.html", user=user)


@app.route("/qr_scanner")
@login_required
def qr_scanner():
    user = current_user_from_session()
    return render_template("qr_scanner.html", user=user)


@app.route("/email_scanner")
@login_required
def email_scanner():
    user = current_user_from_session()
    return render_template("email_scanner.html", user=user)


@app.route("/file_scanner")
@login_required
def file_scanner():
    user = current_user_from_session()
    return render_template("file_scanner.html", user=user)


@app.route("/safety_hub")
@login_required
def safety_hub():
    user = current_user_from_session()
    return render_template("safety_hub.html", user=user)


@app.route("/users")
@admin_required
def users_page():
    admin_user = current_user_from_session()
    # Query all users from MySQL database
    all_users = get_all_users()
    return render_template("users.html", user=admin_user, all_users=all_users)


@app.route("/api/users")
@admin_required
def api_users():
    """Return the authoritative MySQL user list for the admin UI."""
    return jsonify(success=True, users=get_all_users())


@app.route("/admin")
@admin_required
def admin_scan_records():
    admin_user = current_user_from_session()
    email_filter = (request.args.get("email") or "").strip()
    try:
        records = get_admin_scan_records(email_filter)
    except DatabaseUnavailableError:
        app.logger.exception("MySQL unavailable while reading admin scan records")
        return render_template(
            "admin_scans.html", user=admin_user, records=[],
            email_filter=email_filter,
            error="Scan records are temporarily unavailable. Please try again."
        ), 503
    return render_template(
        "admin_scans.html", user=admin_user, records=records,
        email_filter=email_filter
    )


# ---------------------------------------------------------------------------
# Auth API (JSON, called by script.js via fetch)
# ---------------------------------------------------------------------------
@app.route("/register", methods=["POST"])
def register_submit():
    data = request.get_json(silent=True) or request.form
    app.logger.debug("Register attempt with email: %s", data.get("email"))

    full_name = (data.get("fullName") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    confirm_password = data.get("confirmPassword") or ""

    if len(full_name) < 2:
        return jsonify(success=False, field="fullNameInput", message="Please enter your full name."), 400
    if "@" not in email or "." not in email.split("@")[-1]:
        return jsonify(success=False, field="emailInput", message="Please enter a valid email address."), 400
    if len(password) < 8:
        return jsonify(success=False, field="passwordInput", message="Password must be at least 8 characters."), 400
    if password != confirm_password:
        return jsonify(success=False, field="confirmPasswordInput", message="Passwords do not match."), 400

    # --- Check for existing user in MySQL ---
    # NOTE: previously, a DatabaseUnavailableError here silently fell back
    # to a fake "local_" session and returned success=True WITHOUT ever
    # inserting into MySQL. That's why registrations appeared to work on
    # the website but no row showed up in the `users` table. We now log
    # the real error and return a clear failure instead of faking success.
    try:
        existing_user = check_user_by_email(email)
    except DatabaseUnavailableError as e:
        app.logger.error("MySQL unavailable during registration (check_user_by_email): %s", e)
        return jsonify(
            success=False,
            message="We couldn't reach the database right now. Please try again in a moment."
        ), 503

    if existing_user:
        return jsonify(success=False, field="emailInput",
                        message="An account with this email already exists."), 409

    password_hash = generate_password_hash(password, method="pbkdf2:sha256")

    # --- Create the user in MySQL ---
    # Same fix applied here: no more silent local/offline fallback.
    try:
        new_user = create_user(full_name, email, password_hash)
    except DatabaseUnavailableError as e:
        app.logger.error("MySQL unavailable while creating account (create_user): %s", e)
        return jsonify(
            success=False,
            message="We couldn't reach the database right now. Please try again in a moment."
        ), 503

    if not new_user:
        app.logger.error("Failed to create user: %s", email)
        return jsonify(success=False, field="emailInput",
                        message="Could not create account. Please try again."), 500

    send_welcome_email(new_user.get("full_name"), new_user.get("email"))

    session["user_id"] = new_user["id"]
    session["full_name"] = new_user["full_name"]
    session["email"] = new_user["email"]
    session["is_admin"] = is_admin_user(new_user["id"])

    return jsonify(success=True, message="Account created successfully! Redirecting to login…",
                    redirect=url_for("login")), 201


@app.route("/login", methods=["POST"])
def login_submit():
    data = request.get_json(silent=True) or request.form
    app.logger.debug("Login attempt with email: %s", data.get("email"))

    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if "@" not in email:
        return jsonify(success=False, field="emailInput", message="Please enter a valid email address."), 400
    if not password:
        return jsonify(success=False, field="passwordInput", message="Please enter your password."), 400

    try:
        user = check_user_by_email(email)
    except DatabaseUnavailableError:
        app.logger.error("MySQL unavailable during login: %s", email)
        return jsonify(success=False, message="We couldn't reach the database right now. Please try again in a moment."), 503

    if not user:
        return jsonify(success=False, message="Invalid email or password."), 401

    if not user.get("is_active"):
        return jsonify(success=False, message="Your account is inactive. Please contact support."), 403

    stored_hash = user.get("password")
    if not stored_hash or not check_password_hash(stored_hash, password):
        return jsonify(success=False, message="Invalid email or password."), 401

    session["user_id"] = user["id"]
    session["full_name"] = user["full_name"]
    session["email"] = user["email"]
    session["is_admin"] = is_admin_user(user["id"])

    app.logger.info("User logged in successfully: %s (id=%s)", user["email"], user["id"])
    return jsonify(success=True, message="Login successful! Redirecting…", redirect=url_for("dashboard")), 200


# ---------------------------------------------------------------------------
# Excel / CSV export (admin only)
# ---------------------------------------------------------------------------
@app.route("/export-users")
@admin_required
def export_users_excel():
    # Export endpoint disabled. When MySQL is set up, implement user export if needed.
    return jsonify(success=False, message="User export disabled."), 404


@app.route("/export-users-csv")
@admin_required
def export_users_csv():
    return jsonify(success=False, message="User export disabled."), 404


@app.route('/api/whoami')
def api_whoami():
    """Return current session user info for frontend auth guard."""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify(logged_in=False)

    try:
        user = get_user_by_id(user_id)
    except DatabaseUnavailableError:
        return jsonify(logged_in=False)

    if not user:
        # User no longer exists or was deleted
        session.clear()
        return jsonify(logged_in=False)

    return jsonify(logged_in=True, user={
        'id': user['id'],
        'full_name': user['full_name'],
        'email': user['email'],
        'is_active': user.get('is_active'),
        'created_at': user.get('created_at'),
        'is_admin': is_admin_user(user['id'])
    })


# ---------------------------------------------------------------------------
# API — SMS detection
# ---------------------------------------------------------------------------
@app.route("/api/detect-sms", methods=["POST"])
@login_required
def api_detect_sms():
    # Import sms_utils lazily to avoid heavy imports during startup
    import sms_utils

    data = request.get_json(silent=True) or {}
    message = (data.get("message") or "").strip()

    if not message:
        return jsonify(success=False, message="Please enter a message to analyze."), 400
    if len(message) > 1000:
        return jsonify(success=False, message="Message is too long (max 1000 characters)."), 400

    indicators = sms_utils.extract_indicators(message)

    # Ensure models are loaded lazily; if loading fails we'll use rule-based
    # detection so the endpoint remains responsive.
    ensure_models_loaded()

    if sms_model is not None and sms_vectorizer is not None:
        try:
            cleaned = sms_utils.clean_text(message)
            vec = sms_vectorizer.transform([cleaned])
            proba = sms_model.predict_proba(vec)[0]
            classes = list(sms_model.classes_)
            prediction_index = int(proba.argmax())
            prediction = classes[prediction_index]
            confidence = float(proba[prediction_index])
        except Exception:
            app.logger.exception("Error during model prediction; falling back to rules.")
            prediction = "spam" if len(indicators) >= 2 else "ham"
            confidence = 0.6 if indicators else 0.5
    else:
        # Graceful fallback if the model file is missing.
        prediction = "spam" if len(indicators) >= 2 else "ham"
        confidence = 0.6 if indicators else 0.5

    risk_score = sms_utils.combine_risk_score(confidence, prediction, len(indicators))
    level = sms_utils.risk_level(risk_score)
    recommendation = sms_utils.recommendation_for(level)

    if not indicators:
        indicators = ["No strong scam indicators detected"]

    user_id = session.get("user_id")
    if user_id is not None:
        try:
            saved = save_sms_scan(
                user_id, message,
                "Scam" if prediction == "spam" else "Not Scam",
                risk_score
            )
            if not saved:
                app.logger.warning("SMS scan result could not be saved to history for user_id=%s", user_id)
        except Exception:
            app.logger.exception("Failed to save SMS scan result for user_id=%s", user_id)
    else:
        app.logger.warning("SMS scan result not saved because no user_id was found in session.")

    return jsonify(
        success=True,
        prediction="Scam" if prediction == "spam" else "Not Scam",
        status=level,
        risk_score=risk_score,
        confidence=round(confidence, 2),
        indicators=indicators,
        recommendation=recommendation,
    )


# ---------------------------------------------------------------------------
# API — Link checker
# ---------------------------------------------------------------------------
@app.route("/api/check-link", methods=["POST"])
@login_required
def api_check_link():
    # Import link_utils lazily to avoid heavy imports during startup
    import link_utils

    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()

    if not url:
        return jsonify(success=False, message="Please enter a URL to check."), 400
    if len(url) > 2000:
        return jsonify(success=False, message="URL is too long."), 400

    risk_score, indicators = link_utils.analyze_url(url)
    level = link_utils.risk_level(risk_score)
    recommendation = link_utils.recommendation_for(level)

    saved = save_link_scan(session["user_id"], url, level, risk_score)
    if not saved:
        return jsonify(success=False, message="Could not save Link scan record."), 500

    return jsonify(
        success=True,
        url=url,
        status=level,
        risk_score=risk_score,
        indicators=indicators,
        recommendation=recommendation,
    )


# ---------------------------------------------------------------------------
# API — QR scanner
# ---------------------------------------------------------------------------
def analyze_qr_content(decoded_data):
    import qr_utils
    import link_utils

    payload_type = qr_utils.classify_payload(decoded_data)
    if payload_type in ("URL", "UPI_PAYMENT"):
        risk_score, indicators = link_utils.analyze_url(decoded_data)
        level = link_utils.risk_level(risk_score)
        recommendation = link_utils.recommendation_for(level)
    else:
        risk_score, indicators = 10, ["QR contains plain text (not a link)"]
        level = "Safe"
        recommendation = "This QR code does not point to a link. Still, be cautious about acting on unexpected instructions."

    saved = save_qr_scan(session["user_id"], decoded_data, level, risk_score)
    if not saved:
        return {
            "success": False,
            "message": "Could not save QR scan record."
        }

    return {
        "success": True,
        "decoded_data": decoded_data,
        "type": payload_type,
        "status": level,
        "risk_score": risk_score,
        "indicators": indicators,
        "recommendation": recommendation,
    }


@app.route("/api/analyze-qr", methods=["POST"])
@login_required
def api_analyze_qr():
    data = request.get_json(silent=True) or {}
    decoded_data = (data.get("decoded_data") or "").strip()
    if not decoded_data:
        return jsonify(success=False, message="No QR content was decoded."), 400
    if len(decoded_data) > 5000:
        return jsonify(success=False, message="QR content is too long."), 400
    return jsonify(analyze_qr_content(decoded_data))


@app.route("/api/scan-qr", methods=["POST"])
@login_required
def api_scan_qr():
    # Import qr_utils lazily to avoid heavy imports during startup
    import qr_utils
    import link_utils

    if "qr_image" not in request.files:
        return jsonify(success=False, message="Please upload a QR code image."), 400

    file = request.files["qr_image"]
    if file.filename == "":
        return jsonify(success=False, message="No file selected."), 400
    if not qr_utils.allowed_file(file.filename):
        return jsonify(success=False, message="Unsupported file type. Use PNG, JPG, JPEG or WEBP."), 400

    file_bytes = file.read()
    decoded_data, error = qr_utils.decode_qr_from_bytes(file_bytes)
    if error:
        if request.headers.get("X-QR-Camera") == "1" and "no qr code" in error.lower():
            return jsonify(success=False, message=error), 200
        return jsonify(success=False, message=error), 422

    return jsonify(analyze_qr_content(decoded_data))


# ---------------------------------------------------------------------------
# API — Email scanner
# ---------------------------------------------------------------------------
@app.route("/api/scan-email", methods=["POST"])
@login_required
def api_scan_email():
    import scanner_utils

    data = request.get_json(silent=True) or {}
    content = (data.get("content") or "").strip()
    if not content:
        return jsonify(success=False, message="Please enter email content to analyze."), 400
    result = scanner_utils.analyze_email_text(content, source="paste")
    if not result.get("success"):
        return jsonify(result), 400
    metadata = result.get("email_metadata", {})
    saved = save_email_scan(
        session["user_id"],
        metadata.get("sender", ""),
        metadata.get("reply_to", ""),
        metadata.get("subject", ""),
        result.get("status", "Safe"),
        result.get("risk_score", 0),
        result.get("indicators", []),
        result.get("suspicious_urls", []),
    )
    result["history_saved"] = saved
    if not saved:
        app.logger.warning("Email scan completed but history could not be saved.")
        result["history_message"] = "Analysis completed, but scan history could not be saved. Please try again later."
    return jsonify(result)


@app.route("/api/upload-eml", methods=["POST"])
@login_required
def api_upload_eml():
    import scanner_utils

    file = request.files.get("email_file")
    if not file or not file.filename:
        return jsonify(success=False, message="Please select a .eml file to upload."), 400
    filename = file.filename.strip()
    if not filename.lower().endswith(".eml"):
        return jsonify(success=False, message="Unsupported email file. Please upload a .eml file."), 400
    try:
        file_bytes = file.stream.read()
    except Exception:
        return jsonify(success=False, message="The selected email file could not be read."), 400
    result = scanner_utils.analyze_eml_file(file_bytes, filename)
    if not result["success"]:
        return jsonify(result), 400
    metadata = result.get("email_metadata", {})
    saved = save_email_scan(
        session["user_id"],
        metadata.get("sender", ""),
        metadata.get("reply_to", ""),
        metadata.get("subject", ""),
        result.get("status", "Safe"),
        result.get("risk_score", 0),
        result.get("indicators", []),
        result.get("suspicious_urls", []),
    )
    result["history_saved"] = saved
    if not saved:
        app.logger.warning("EML scan completed but history could not be saved.")
        result["history_message"] = "Analysis completed, but scan history could not be saved. Please try again later."
    return jsonify(result)


# ---------------------------------------------------------------------------
# API — File scanner
# ---------------------------------------------------------------------------
@app.route("/api/scan-file", methods=["POST"])
@login_required
def api_scan_file():
    import scanner_utils

    file = request.files.get("file")
    if not file or not file.filename:
        return jsonify(success=False, message="Please select a file to scan."), 400
    try:
        file_bytes = file.stream.read()
    except Exception:
        return jsonify(success=False, message="The selected file could not be read."), 400
    result = scanner_utils.analyze_uploaded_file(
        file.filename.strip(), file_bytes, file.mimetype
    )
    if not result["success"]:
        return jsonify(result), 400
    safe_filename = secure_filename(file.filename.replace("\\", "/").rsplit("/", 1)[-1])[:255]
    saved = save_file_scan(
        session["user_id"],
        safe_filename or "uploaded-file",
        result.get("file_type", "UNKNOWN"),
        result.get("file_size", len(file_bytes)),
        result.get("status", "No Known Threats Detected"),
        result.get("risk_score", 0),
        result.get("indicators", []),
        result.get("suspicious_urls", []),
    )
    result["history_saved"] = saved
    if not saved:
        app.logger.warning("File scan completed but history could not be saved.")
        result["history_message"] = "Analysis completed, but scan history could not be saved. Please try again later."
    return jsonify(result)


# ---------------------------------------------------------------------------
# Error handling — never leak stack traces to the user
# ---------------------------------------------------------------------------
@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page not found."), 404


@app.errorhandler(413)
def too_large(e):
    return jsonify(success=False, message="Uploaded file exceeds the 15 MB per-file limit."), 413


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", code=500, message="Something went wrong. Please try again."), 500


if __name__ == "__main__":
    # Production-safe host/port binding while keeping the same local
    # development debug trace behavior available when run directly.
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    app.run(debug=False, host=host, port=port, use_reloader=False)