import os, tempfile, unittest
from app import app, bcrypt
from database import get_db

class SecureLoginTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False)
        self.tmp.close()
        app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SECRET_KEY="test-secret", DATABASE_PATH=self.tmp.name, SHOW_RESET_LINKS=True)
        self.client = app.test_client()
        with app.app_context():
            from database import init_db
            init_db()

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_all_ten_page_routes_exist(self):
        routes = {r.rule for r in app.url_map.iter_rules()}
        expected = {"/", "/register", "/login", "/forgot-password", "/reset-password/<token>",
                    "/dashboard", "/profile", "/change-password", "/two-factor", "/login-activity"}
        self.assertTrue(expected.issubset(routes))

    def test_registration_login_and_protected_dashboard(self):
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        response = self.client.post("/register", data={"name":"Test User","email":"test@example.com",
            "password":"StrongPass123!","confirm_password":"StrongPass123!"}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        response = self.client.post("/login", data={"email":"test@example.com","password":"StrongPass123!"}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Welcome", response.data)
        self.assertEqual(self.client.get("/profile").status_code, 200)

if __name__ == "__main__":
    unittest.main()
