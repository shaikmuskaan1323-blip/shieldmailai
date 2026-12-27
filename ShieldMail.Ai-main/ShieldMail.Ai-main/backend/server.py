"""
ShieldMail.AI backend API server.
"""

import hashlib
import hmac
import json
import os
import secrets
import sys
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

def load_env():
    env_path = os.path.join(PROJECT_ROOT, ".env")
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as env_file:
        for line in env_file:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())

load_env()

from ml_engine import FEATURE_DESCRIPTIONS, engine
from dataset_store import DatasetStore

HOST = os.getenv("BACKEND_HOST", "127.0.0.1")
PORT = int(os.getenv("BACKEND_PORT", "8080"))
FRONTEND_ORIGINS = [
    origin.strip()
    for origin in os.getenv("FRONTEND_ORIGIN", "http://127.0.0.1:8081").split(",")
    if origin.strip()
]
HISTORY_FILE = os.path.join(PROJECT_ROOT, "history.json")
LOGIN_EMAILS_FILE = os.path.join(PROJECT_ROOT, "login_emails.json")
USERS_FILE = os.path.join(PROJECT_ROOT, "users.json")
DATASET_STORE = DatasetStore(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))


def load_users():
    if os.path.exists(USERS_FILE):
        try:
            with open(USERS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except Exception:
            pass
    return []


def save_users(users):
    try:
        with open(USERS_FILE, "w", encoding="utf-8") as f:
            json.dump(users, f, indent=2)
    except Exception as e:
        print(f"Error saving users: {e}")


def hash_password(password, salt_hex=None):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return salt.hex(), digest.hex()


def verify_password(password, salt_hex, expected_hash_hex):
    try:
        _, actual_hash_hex = hash_password(password, salt_hex)
        return hmac.compare_digest(actual_hash_hex, expected_hash_hex)
    except Exception:
        return False


def load_login_emails():
    if os.path.exists(LOGIN_EMAILS_FILE):
        try:
            with open(LOGIN_EMAILS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except Exception:
            pass
    return []


def save_login_emails(records):
    try:
        with open(LOGIN_EMAILS_FILE, "w", encoding="utf-8") as f:
            json.dump(records[:500], f, indent=2)
    except Exception as e:
        print(f"Error saving login emails: {e}")


def load_history():
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return [
        {"email": "john.doe@gmail.com", "domain": "gmail.com", "classification": "Legitimate Email", "risk_score": 10, "risk_level": "Low", "created_at": "2026-11-12 10:15"},
        {"email": "user9823@tempmail.com", "domain": "tempmail.com", "classification": "Disposable Email", "risk_score": 96, "risk_level": "Critical", "created_at": "2026-11-12 11:30"},
        {"email": "x89df893qkd02@crypto-rewards.top", "domain": "crypto-rewards.top", "classification": "Suspicious Email", "risk_score": 84, "risk_level": "High", "created_at": "2026-11-12 12:45"},
        {"email": "sarah.connor@harvard.edu", "domain": "harvard.edu", "classification": "Legitimate Email", "risk_score": 8, "risk_level": "Low", "created_at": "2026-11-12 14:20"}
    ]


def save_history(records):
    try:
        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(records[:200], f, indent=2)
    except Exception as e:
        print(f"Error saving history: {e}")


class ShieldMailHandler(BaseHTTPRequestHandler):
    def _cors_origin(self):
        origin = self.headers.get("Origin", "")
        return origin if origin in FRONTEND_ORIGINS else (FRONTEND_ORIGINS[0] if FRONTEND_ORIGINS else "")

    def _send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", self._cors_origin())
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", self._cors_origin())
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path in ("", "/"):
            frontend_url = os.getenv("SHIELDMAIL_API_URL", "http://localhost:8080")
            frontend_url = frontend_url.replace(":8080", ":8081")
            self.send_response(302)
            self.send_header("Location", frontend_url)
            self.end_headers()
            return

        if path == "/api/history":
            history = load_history()
            self._send_json({"status": "success", "history": history})
            return

        if path == "/api/login-emails":
            self._send_json({"status": "success", "logins": load_login_emails()})
            return

        if path == "/api/profile":
            from urllib.parse import parse_qs
            email = parse_qs(parsed.query).get("email", [""])[0].strip().lower()
            if not email:
                self._send_json({"status": "error", "message": "Email is required"}, status=400)
                return
            users = load_users()
            user = next((u for u in users if str(u.get("email", "")).lower() == email), None)
            if not user:
                self._send_json({"status": "error", "message": "Account not found"}, status=404)
                return
            self._send_json({
                "status": "success",
                "profile": {
                    "email": user.get("email", ""),
                    "name": user.get("name", ""),
                    "role": user.get("role", ""),
                    "organization": user.get("organization", ""),
                    "phone": user.get("phone", ""),
                    "bio": user.get("bio", ""),
                    "created_at": user.get("created_at", "")
                }
            })
            return

        if path == "/api/model-info":
            info = engine.get_model_info()
            info["descriptions"] = FEATURE_DESCRIPTIONS
            self._send_json({"status": "success", "model_info": info})
            return

        if path == "/api/stats":
            history = load_history()
            total = len(history)
            legit = sum(1 for r in history if r.get("classification") == "Legitimate Email")
            disp = sum(1 for r in history if r.get("classification") == "Disposable Email")
            susp = sum(1 for r in history if r.get("classification") == "Suspicious Email")
            self._send_json({
                "status": "success",
                "stats": {"total": total, "legit": legit, "disp": disp, "susp": susp}
            })
            return

        if path == "/api/dataset/summary":
            self._send_json({"status": "success", "summary": DATASET_STORE.summary()})
            return

        if path == "/api/dataset/sample":
            from urllib.parse import parse_qs
            limit = int(parse_qs(parsed.query).get("limit", ["10"])[0])
            self._send_json({"status": "success", "rows": DATASET_STORE.sample(limit)})
            return

        if path == "/api/dataset/pca":
            from urllib.parse import parse_qs
            limit = int(parse_qs(parsed.query).get("limit", ["10"])[0])
            self._send_json({"status": "success", "rows": DATASET_STORE.pca_sample(limit)})
            return

        if path == "/api/dataset/search":
            from urllib.parse import parse_qs
            email = parse_qs(parsed.query).get("email", [""])[0]
            record = DATASET_STORE.find_email(email)
            self._send_json({
                "status": "success",
                "found": record is not None,
                "record": record
            })
            return

        self._send_json({"status": "error", "message": "Endpoint not found"}, status=404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        content_length = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_length) if content_length > 0 else b"{}"

        try:
            payload = json.loads(post_data.decode("utf-8")) if post_data else {}
        except Exception:
            payload = {}

        if path == "/api/analyze":
            email = payload.get("email", "")
            dns_check = payload.get("dns_check", True)
            if not email:
                self._send_json({"status": "error", "message": "Email address is required"}, status=400)
                return

            result = engine.analyze(email, check_dns=dns_check)
            dataset_match = DATASET_STORE.find_email(email)
            if dataset_match:
                result["dataset_match"] = dataset_match
                result["dataset_recorded"] = True
                spam = str(dataset_match.get("Spam", "False")).lower() == "true"
                disposable = str(dataset_match.get("Disposable", "False")).lower() == "true"
                result["dataset_verdict"] = "FAKE / RISKY" if spam or disposable else "REAL / LEGITIMATE"
            else:
                result["dataset_match"] = None
                result["dataset_recorded"] = False
                result["dataset_verdict"] = "NOT IN DATASET"

            # Save to persistent history
            history = load_history()
            history.insert(0, {
                "email": result["email"],
                "domain": result["domain"],
                "classification": result["classification"],
                "risk_score": result["risk_score"],
                "risk_level": result["risk_level"],
                "created_at": result["created_at"]
            })
            save_history(history)

            self._send_json({"status": "success", "result": result})
            return

        if path == "/api/batch":
            emails = payload.get("emails", [])
            dns_check = payload.get("dns_check", False)
            if not isinstance(emails, list) or not emails:
                self._send_json({"status": "error", "message": "List of emails required"}, status=400)
                return

            results = []
            history = load_history()
            for email in emails[:50]:  # Cap at 50 for safety
                res = engine.analyze(email, check_dns=dns_check)
                results.append(res)
                history.insert(0, {
                    "email": res["email"],
                    "domain": res["domain"],
                    "classification": res["classification"],
                    "risk_score": res["risk_score"],
                    "risk_level": res["risk_level"],
                    "created_at": res["created_at"]
                })
            save_history(history)

            self._send_json({"status": "success", "count": len(results), "results": results})
            return

        if path == "/api/clear-history":
            save_history([])
            self._send_json({"status": "success", "message": "History cleared"})
            return

        if path == "/api/register":
            email = str(payload.get("email", "")).strip().lower()
            password = str(payload.get("password", ""))
            name = str(payload.get("name", "")).strip()[:120]
            if not email or "@" not in email or len(email) > 254:
                self._send_json({"status": "error", "message": "Please enter a valid email address."}, status=400)
                return
            if len(password) < 8:
                self._send_json({"status": "error", "message": "Password must be at least 8 characters."}, status=400)
                return

            users = load_users()
            if any(str(u.get("email", "")).lower() == email for u in users):
                self._send_json({"status": "error", "message": "An account with this email already exists."}, status=409)
                return

            salt_hex, pwd_hash = hash_password(password)
            created_at = datetime.now().strftime("%Y-%m-%d %H:%M")
            users.append({
                "email": email,
                "name": name,
                "salt": salt_hex,
                "password_hash": pwd_hash,
                "created_at": created_at
            })
            save_users(users)

            logins = load_login_emails()
            logins.insert(0, {
                "email": email,
                "name": name,
                "action": "signup",
                "remember": True,
                "created_at": created_at
            })
            save_login_emails(logins)

            self._send_json({"status": "success", "user": {"email": email, "name": name}})
            return

        if path == "/api/login":
            email = str(payload.get("email", "")).strip().lower()
            password = str(payload.get("password", ""))
            remember = bool(payload.get("remember", False))
            if not email or "@" not in email or not password:
                self._send_json({"status": "error", "message": "Invalid email address or password."}, status=401)
                return

            users = load_users()
            user = next((u for u in users if str(u.get("email", "")).lower() == email), None)
            if not user or not verify_password(password, user.get("salt", ""), user.get("password_hash", "")):
                self._send_json({"status": "error", "message": "Invalid email address or password."}, status=401)
                return

            logins = load_login_emails()
            logins.insert(0, {
                "email": email,
                "name": user.get("name", ""),
                "action": "login",
                "remember": remember,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M")
            })
            save_login_emails(logins)

            self._send_json({"status": "success", "user": {"email": email, "name": user.get("name", "")}})
            return

        if path == "/api/login-emails":
            email = str(payload.get("email", "")).strip().lower()
            if not email or "@" not in email or len(email) > 254:
                self._send_json({"status": "error", "message": "Valid email address is required"}, status=400)
                return

            name = str(payload.get("name", "")).strip()[:120]
            action = str(payload.get("action", "login")).strip().lower()
            if action not in ("login", "signup"):
                action = "login"
            remember = bool(payload.get("remember", False))
            record = {
                "email": email,
                "name": name,
                "action": action,
                "remember": remember,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M")
            }
            logins = load_login_emails()
            logins.insert(0, record)
            save_login_emails(logins)
            self._send_json({"status": "success", "record": record})
            return

        if path == "/api/delete-login-email":
            email = str(payload.get("email", "")).strip().lower()
            action = str(payload.get("action", "")).strip().lower()
            created_at = str(payload.get("created_at", "")).strip()
            logins = load_login_emails()
            idx = next(
                (i for i, r in enumerate(logins)
                 if str(r.get("email", "")).lower() == email
                 and (not action or r.get("action") == action)
                 and (not created_at or r.get("created_at") == created_at)),
                -1
            )
            if idx != -1:
                logins.pop(idx)
                save_login_emails(logins)
            self._send_json({"status": "success", "deleted": idx != -1})
            return

        if path == "/api/profile":
            email = str(payload.get("email", "")).strip().lower()
            if not email or "@" not in email:
                self._send_json({"status": "error", "message": "Valid email is required."}, status=400)
                return
            users = load_users()
            user = next((u for u in users if str(u.get("email", "")).lower() == email), None)
            if not user:
                self._send_json({"status": "error", "message": "Account not found."}, status=404)
                return
            user["name"] = str(payload.get("name", user.get("name", ""))).strip()[:120]
            user["role"] = str(payload.get("role", "")).strip()[:80]
            user["organization"] = str(payload.get("organization", "")).strip()[:120]
            user["phone"] = str(payload.get("phone", "")).strip()[:40]
            user["bio"] = str(payload.get("bio", "")).strip()[:300]
            save_users(users)
            self._send_json({
                "status": "success",
                "profile": {
                    "email": user.get("email", ""),
                    "name": user.get("name", ""),
                    "role": user.get("role", ""),
                    "organization": user.get("organization", ""),
                    "phone": user.get("phone", ""),
                    "bio": user.get("bio", ""),
                    "created_at": user.get("created_at", "")
                }
            })
            return

        if path == "/api/change-password":
            email = str(payload.get("email", "")).strip().lower()
            current_password = str(payload.get("current_password", ""))
            new_password = str(payload.get("new_password", ""))
            if not email or not current_password:
                self._send_json({"status": "error", "message": "Current password is required."}, status=400)
                return
            if len(new_password) < 8:
                self._send_json({"status": "error", "message": "New password must be at least 8 characters."}, status=400)
                return
            users = load_users()
            user = next((u for u in users if str(u.get("email", "")).lower() == email), None)
            if not user or not verify_password(current_password, user.get("salt", ""), user.get("password_hash", "")):
                self._send_json({"status": "error", "message": "Current password is incorrect."}, status=401)
                return
            salt_hex, pwd_hash = hash_password(new_password)
            user["salt"] = salt_hex
            user["password_hash"] = pwd_hash
            save_users(users)
            self._send_json({"status": "success", "message": "Password updated successfully."})
            return

        if path == "/api/clear-login-emails":
            save_login_emails([])
            self._send_json({"status": "success", "message": "Login emails cleared"})
            return

        self._send_json({"status": "error", "message": "Endpoint not found"}, status=404)


def run_server():
    server_address = (HOST, PORT)
    httpd = ThreadingHTTPServer(server_address, ShieldMailHandler)
    print(f"===========================================================")
    print(f" ShieldMail.AI Python Server is running!")
    print(f" Web UI & REST API: http://localhost:{PORT}")
    print(f" API host: {HOST}:{PORT}")
    print(f" Frontend origins: {', '.join(FRONTEND_ORIGINS)}")
    print(f" ML Model: Scikit-Learn Random Forest Classifier")
    print(f"===========================================================")
    sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        httpd.server_close()


if __name__ == "__main__":
    run_server()
