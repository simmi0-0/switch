import json
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import app as sentinel
from werkzeug.security import check_password_hash, generate_password_hash


class SentinelAppTests(unittest.TestCase):
    def setUp(self):
        sentinel.app.config["TESTING"] = True
        self.client = sentinel.app.test_client()
        sentinel._remote_lock_requested = False
        sentinel._siren_active = False
        sentinel._pin_hash = generate_password_hash(sentinel.PIN)
        sentinel._pin_is_persisted = False
        sentinel._credentials = []
        sentinel._webauthn_user_id = None
        sentinel._settings = {}
        self.settings_directory = tempfile.TemporaryDirectory()
        sentinel.SETTINGS_PATH = sentinel.Path(self.settings_directory.name) / "settings.json"
        self.headers = {
            "Origin": "http://localhost",
            "X-Sentinel-Request": "1",
        }
        sentinel._login_attempts.clear()

    def tearDown(self):
        self.settings_directory.cleanup()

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

    def test_pin_can_be_changed_and_persists_as_a_hash(self):
        response = self.client.post(
            "/api/login",
            json={"pin": sentinel.PIN},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        response = self.client.post(
            "/api/pin",
            json={"current_pin": sentinel.PIN, "new_pin": "12345678", "confirm_pin": "12345678"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        saved_settings = json.loads(sentinel.SETTINGS_PATH.read_text(encoding="utf-8"))
        self.assertTrue(check_password_hash(saved_settings["pin_hash"], "12345678"))
        self.assertNotEqual(saved_settings["pin_hash"], "12345678")
        self.client.post("/api/logout", headers=self.headers)
        self.assertEqual(
            self.client.post(
                "/api/login",
                json={"pin": sentinel.PIN},
                headers=self.headers,
            ).status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                "/api/login",
                json={"pin": "12345678"},
                headers=self.headers,
            ).status_code,
            200,
        )

    def test_pin_change_requires_matching_confirmation(self):
        self.client.post("/api/login", json={"pin": sentinel.PIN}, headers=self.headers)
        response = self.client.post(
            "/api/pin",
            json={"current_pin": sentinel.PIN, "new_pin": "12345678", "confirm_pin": "87654321"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(sentinel.SETTINGS_PATH.exists())

    def test_passkey_setup_requires_https(self):
        self.client.post("/api/login", json={"pin": sentinel.PIN}, headers=self.headers)
        response = self.client.post(
            "/api/passkeys/register/options",
            json={},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"require HTTPS", response.data)

    def test_passkey_challenge_is_one_time(self):
        with sentinel.app.test_request_context():
            sentinel._save_webauthn_challenge("authentication", b"test-challenge")
            self.assertEqual(
                sentinel._consume_webauthn_challenge("authentication"),
                b"test-challenge",
            )
            self.assertIsNone(sentinel._consume_webauthn_challenge("authentication"))

    def test_passkey_registration_options_are_created_over_https(self):
        self.client.post("/api/login", json={"pin": sentinel.PIN}, headers=self.headers)
        headers = dict(self.headers, Origin="https://localhost")
        response = self.client.post(
            "/api/passkeys/register/options",
            json={},
            headers=headers,
            base_url="https://localhost",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'"challenge"', response.data)
        settings = json.loads(sentinel.SETTINGS_PATH.read_text(encoding="utf-8"))
        self.assertTrue(settings["user_id"])
        self.assertNotIn("pin_hash", settings)

    def test_passkey_registration_verifies_and_persists_credential(self):
        self.client.post("/api/login", json={"pin": sentinel.PIN}, headers=self.headers)
        headers = dict(self.headers, Origin="https://localhost")
        response = self.client.post(
            "/api/passkeys/register/options",
            json={},
            headers=headers,
            base_url="https://localhost",
        )
        self.assertEqual(response.status_code, 200)
        with patch.object(
            sentinel,
            "verify_registration_response",
            return_value=SimpleNamespace(
                credential_id=b"credential-id",
                credential_public_key=b"public-key",
                sign_count=0,
            ),
        ):
            response = self.client.post(
                "/api/passkeys/register/verify",
                json={},
                headers=headers,
                base_url="https://localhost",
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(sentinel._credentials[0]["id"], sentinel._encode_bytes(b"credential-id"))
        saved_settings = json.loads(sentinel.SETTINGS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(saved_settings["credentials"]), 1)

    def test_passkey_sign_in_verifies_and_updates_counter(self):
        credential_id = sentinel._encode_bytes(b"credential-id")
        sentinel._credentials = [{
            "id": credential_id,
            "public_key": sentinel._encode_bytes(b"public-key"),
            "sign_count": 1,
        }]
        sentinel._webauthn_user_id = sentinel._encode_bytes(b"user-id")
        headers = dict(self.headers, Origin="https://localhost")
        response = self.client.post(
            "/api/passkeys/login/options",
            json={},
            headers=headers,
            base_url="https://localhost",
        )
        self.assertEqual(response.status_code, 200)
        with patch.object(
            sentinel,
            "verify_authentication_response",
            return_value=SimpleNamespace(new_sign_count=2),
        ):
            response = self.client.post(
                "/api/passkeys/login/verify",
                json={"id": credential_id},
                headers=headers,
                base_url="https://localhost",
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(sentinel._credentials[0]["sign_count"], 2)
        self.assertEqual(
            self.client.get("/api/status", headers=headers, base_url="https://localhost").status_code,
            200,
        )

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
