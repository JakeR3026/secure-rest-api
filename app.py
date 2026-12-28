import jwt
import os
import re
from datetime import datetime, timedelta, timezone
from functools import wraps
from database import initialise_database, create_user, get_user_by_username
from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Cache-Control"] = "no-store"

    return response
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[]
)
app.config["TESTING"] = False
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY environment variable is required")
    
def valid_username(username):
    if not isinstance(username, str):
        return False

    if len(username) < 3 or len(username) > 30:
        return False

    return re.fullmatch(r"[a-zA-Z0-9_]+", username) is not None

def valid_password(password):
    if not isinstance(password, str):
        return False

    return 12 <= len(password) <= 128

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None

        if "Authorization" in request.headers:
            auth_header = request.headers["Authorization"]

            parts = auth_header.split()

            if len(parts) == 2 and parts[0].lower() == "bearer":
                token = parts[1]

        if not token:
            return jsonify({"error": "Token is missing"}), 401

        try:
            data = jwt.decode(
                token,
                app.config["SECRET_KEY"],
                algorithms=["HS256"]
            )

            current_user = get_user_by_username(data["sub"])

            if current_user is None:
                return jsonify({"error": "User no longer exists"}), 401

        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token has expired"}), 401

        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401

        return f(current_user, *args, **kwargs)

    return decorated


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "message": "Secure REST API is running",
        "status": "success"
    })


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()

    if not data:
        return jsonify({"error": "JSON data required"}), 400

    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400
    if not valid_username(username):
        return jsonify({"error": "Username must be 3-30 characters and contain only letters, numbers and underscores"
        }), 400
    if not valid_password(password):
        return jsonify({"error": "Password must be between 12 and 128 characters"
        }), 400
    hashed_password = generate_password_hash(password)

    success = create_user(username, hashed_password)

    if not success:
        return jsonify({"error": "Username already exists"}), 409

    return jsonify({
        "message": "User registered successfully"
    }), 201



@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    data = request.get_json()

    if not data:
        return jsonify({"error": "JSON data required"}), 400

    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400
    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400
    user = get_user_by_username(username)

    if user is None or not check_password_hash(user["password"], password):
        return jsonify({"error": "Invalid username or password"}), 401

    payload = {
        "sub": username,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=30)
    }

    token = jwt.encode(
        payload,
        app.config["SECRET_KEY"],
        algorithm="HS256"
    )

    return jsonify({
        "message": "Login successful",
        "token": token
    }), 200


@app.route("/profile", methods=["GET"])
@token_required
def profile(current_user):
    return jsonify({
        "message": "Access granted",
        "username": current_user["username"]
    }), 200


if __name__ == "__main__":
    initialise_database()
    app.run(debug=True)
