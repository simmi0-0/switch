import unittest
from unittest.mock import patch

import app as sentinel


class SentinelAppTests(unittest.TestCase):
    def setUp(self):
        sentinel.app.config["TESTING"] = True
        self.client = sentinel.app.test_client()
        sentinel._remote_lock_requested = False
        sentinel._siren_active = False
        self.headers = {
            "Origin": "http://localhost",
            "X-Sentinel-Request": "1",
        }
        sentinel._login_attempts.clear()

    def test_commands_require_pairing(self):
        response = self.client.post("/api/lock", headers=self.headers)
        self.assertEqual(response.status_code, 401)

    def test_home_serves_the_dashboard(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Sentinel", response.data)
        response.close()

    def test_pin_authenticates_and_lock_command_works(self):
        response = self.client.post(
            "/api/login",
            json={"pin": sentinel.PIN},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        with patch.object(sentinel, "lock_workstation") as lock_workstation:
            response = self.client.post("/api/lock", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        lock_workstation.assert_called_once_with()

    def test_invalid_pin_is_rejected(self):
        response = self.client.post(
            "/api/login",
            json={"pin": "wrong"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 401)

    def test_login_rejects_cross_origin_requests(self):
        headers = dict(self.headers, Origin="http://attacker.example")
        response = self.client.post(
            "/api/login",
            json={"pin": sentinel.PIN},
            headers=headers,
        )
        self.assertEqual(response.status_code, 403)

    def test_login_rate_limits_repeated_invalid_pins(self):
        for _ in range(5):
            response = self.client.post(
                "/api/login",
                json={"pin": "wrong"},
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 401)
        response = self.client.post(
            "/api/login",
            json={"pin": sentinel.PIN},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 429)


if __name__ == "__main__":
    unittest.main()
