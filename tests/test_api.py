
import os
import tempfile
import unittest
from werkzeug.security import check_password_hash
from app import app, limiter
from app import app, limiter, valid_username, valid_password
import database


class APISecurityTests(unittest.TestCase):

    def setUp(self):
        limiter.reset()
        self.db_fd, self.db_path = tempfile.mkstemp()

        database.DATABASE_NAME = self.db_path
        database.initialise_database()

        self.app = app
        self.app.config["TESTING"] = True

        self.client = self.app.test_client()

    def tearDown(self):
        database.DATABASE_NAME = "users.db"
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_home_endpoint(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)

    def test_registration_success(self):
        response = self.client.post(
            "/register",
            json={
                "username": "testuser",
                "password": "TestPassword123!"
            }
        )

        self.assertEqual(response.status_code, 201)

    def test_duplicate_registration(self):
        user_data = {
            "username": "testuser",
            "password": "TestPassword123!"
        }

        self.client.post("/register", json=user_data)
        response = self.client.post("/register", json=user_data)

        self.assertEqual(response.status_code, 409)

    def test_login_success(self):
        user_data = {
            "username": "testuser",
            "password": "TestPassword123!"
        }

        self.client.post("/register", json=user_data)

        response = self.client.post("/login", json=user_data)

        self.assertEqual(response.status_code, 200)
        self.assertIn("token", response.get_json())

    def test_login_wrong_password(self):
        self.client.post(
            "/register",
            json={
                "username": "testuser",
                "password": "TestPassword123!"
            }
        )

        response = self.client.post(
            "/login",
            json={
                "username": "testuser",
                "password": "WrongPassword123!"
            }
        )

        self.assertEqual(response.status_code, 401)

    def test_profile_without_token(self):
        response = self.client.get("/profile")

        self.assertEqual(response.status_code, 401)

    def test_sql_injection_username(self):
        malicious_username = "' OR '1'='1"

        response = self.client.post(
            "/login",
            json={
                "username": malicious_username,
                "password": "anything"
            }
        )

        self.assertEqual(response.status_code, 401)

    def test_invalid_jwt(self):
        response = self.client.get(
            "/profile",
            headers={
                "Authorization": "Bearer invalid.token.value"
            }
        )

        self.assertEqual(response.status_code, 401)

    def test_password_is_hashed(self):
        self.client.post(
            "/register",
            json={
                "username": "hashtest",
                "password": "TestPassword123!"
            }
        )

        user = database.get_user_by_username("hashtest")

        self.assertNotEqual(
            user["password"],
            "TestPassword123!"
        )

        self.assertTrue(
            check_password_hash(
                user["password"],
                "TestPassword123!"
            )
        )

    def test_registration_missing_password(self):
        response = self.client.post(
            "/register",
            json={"username": "missingpassword"}
        )

        self.assertEqual(response.status_code, 400)

    def test_login_rate_limit(self):
        for _ in range(5):
            response = self.client.post(
                "/login",
                json={
                    "username": "testuser",
                    "password": "wrongpassword"
                }
            )
            self.assertEqual(response.status_code, 401)

        response = self.client.post(
            "/login",
            json={
                "username": "testuser",
                "password": "wrongpassword"
            }
        )

        self.assertEqual(response.status_code, 429)

    def test_invalid_username_rejected(self):
        self.assertFalse(valid_username("Ja"))
        self.assertFalse(valid_username("Jake!!!"))

    def test_valid_username_accepted(self):
        self.assertTrue(valid_username("Jake123"))

    def test_password_validation(self):
        self.assertFalse(valid_password("Short1!"))
        self.assertTrue(valid_password("StrongPassword123!"))
        self.assertFalse(valid_password("A" * 129))

    def test_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff"
        )
        self.assertEqual(
            response.headers["X-Frame-Options"],
            "DENY"
        )
        self.assertEqual(
            response.headers["Content-Security-Policy"],
            "default-src 'self'"
        )
        self.assertEqual(
            response.headers["Cache-Control"],

        "no-store"
    )

if __name__ == "__main__":
    unittest.main()
