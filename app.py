import base64
import ipaddress
import json
import logging
import os
import platform
import secrets
import threading
import time
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, jsonify, request, send_file, session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from werkzeug.security import check_password_hash, generate_password_hash


app = Flask(__name__)
app.secret_key = os.environ.get("SENTINEL_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
)

DEVICE_NAME = platform.node() or "This laptop"
PIN = os.environ.get("SENTINEL_PIN") or f"{secrets.randbelow(100_000_000):08d}"
if not PIN.isdigit() or not 6 <= len(PIN) <= 12:
    raise ValueError("SENTINEL_PIN must contain 6 to 12 digits.")
SETTINGS_PATH = Path(
    os.environ.get("SENTINEL_SETTINGS_PATH", Path(__file__).with_name("sentinel_settings.json"))
)
TLS_CERT = os.environ.get("SENTINEL_TLS_CERT")
TLS_KEY = os.environ.get("SENTINEL_TLS_KEY")
if bool(TLS_CERT) != bool(TLS_KEY):
    raise ValueError("Set both SENTINEL_TLS_CERT and SENTINEL_TLS_KEY to enable HTTPS.")
app.config["SESSION_COOKIE_SECURE"] = bool(TLS_CERT)


def _load_settings():
    try:
        with SETTINGS_PATH.open(encoding="utf-8") as settings_file:
            settings = json.load(settings_file)
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Could not read Sentinel settings at {SETTINGS_PATH}.") from error
    if not isinstance(settings, dict):
        raise RuntimeError(f"Sentinel settings at {SETTINGS_PATH} are invalid.")
    return settings


_settings = _load_settings()
_stored_pin_hash = _settings.get("pin_hash")
if _stored_pin_hash is not None and not isinstance(_stored_pin_hash, str):
    raise RuntimeError(f"Sentinel settings at {SETTINGS_PATH} contain an invalid PIN hash.")
_pin_hash = _stored_pin_hash or generate_password_hash(PIN)
_pin_is_persisted = bool(_settings.get("pin_hash"))
_credentials = _settings.get("credentials", [])
_webauthn_user_id = _settings.get("user_id")
if not isinstance(_credentials, list) or any(
    not isinstance(item, dict)
    or not all(isinstance(item.get(key), str) for key in ("id", "public_key"))
    or not isinstance(item.get("sign_count"), int)
    or item["sign_count"] < 0
    for item in _credentials
):
    raise RuntimeError(f"Sentinel settings at {SETTINGS_PATH} contain invalid passkeys.")
if _webauthn_user_id is not None and not isinstance(_webauthn_user_id, str):
    raise RuntimeError(f"Sentinel settings at {SETTINGS_PATH} contain an invalid user ID.")
_settings_lock = threading.Lock()
_pin_lock = _settings_lock

_login_attempts = {}
_login_lock = threading.Lock()
_webauthn_challenges = {}
_webauthn_challenge_lock = threading.Lock()
_siren_stop = threading.Event()
_siren_thread = None
_siren_lock = threading.Lock()
_siren_active = False
_remote_lock_requested = False


def _encode_bytes(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode_bytes(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _save_settings(pin_hash, credentials, user_id):
    settings = {"credentials": credentials}
    if pin_hash:
        settings["pin_hash"] = pin_hash
    if user_id:
        settings["user_id"] = user_id
    temporary_path = SETTINGS_PATH.with_name(SETTINGS_PATH.name + ".tmp")
    try:
        SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        with temporary_path.open("w", encoding="utf-8") as settings_file:
            json.dump(settings, settings_file)
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, SETTINGS_PATH)
    except OSError:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass
        raise
    return settings


def _is_private_client():
    try:
        return ipaddress.ip_address(request.remote_addr).is_private
    except (TypeError, ValueError):
        return False


def _check_request():
    if not _is_private_client():
        return jsonify(error="Sentinel accepts private-network connections only."), 403
    if request.headers.get("X-Sentinel-Request") != "1":
        return jsonify(error="Invalid request."), 400
    origin = request.headers.get("Origin")
    if origin and urlsplit(origin).netloc != request.host:
        return jsonify(error="Cross-origin requests are not allowed."), 403
    return None


def _authenticated(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        denied = _check_request()
        if denied:
            return denied
        if not session.get("authenticated"):
            return jsonify(error="Enter the pairing PIN to continue."), 401
        return function(*args, **kwargs)

    return wrapper


def _secure_webauthn_request():
    if not request.is_secure:
        return jsonify(error="Biometric passkeys require HTTPS. Configure a trusted local certificate first."), 400
    return None


def _rp_id():
    return urlsplit(request.host_url).hostname


def _expected_origin():
    return request.host_url.rstrip("/")


def lock_workstation():
    if platform.system() != "Windows":
        raise RuntimeError("Remote lock is currently supported on Windows only.")
    import ctypes

    if not ctypes.windll.user32.LockWorkStation():
        raise OSError("Windows could not lock this workstation.")


def _play_siren():
    global _siren_active
    try:
        import winsound

        deadline = time.monotonic() + 30
        tones = (900, 1250, 900, 1500)
        while not _siren_stop.is_set() and time.monotonic() < deadline:
            for frequency in tones:
                if _siren_stop.is_set() or time.monotonic() >= deadline:
                    break
                winsound.Beep(frequency, 250)
                if _siren_stop.wait(0.05):
                    break
    except (RuntimeError, OSError):
        app.logger.exception("Could not play the laptop siren.")
    finally:
        with _siren_lock:
            _siren_active = False


@app.get("/")
def home():
    return send_file(Path(__file__).with_name("index.html"))


@app.post("/api/login")
def login():
    denied = _check_request()
    if denied:
        return denied
    client = request.remote_addr
    now = time.monotonic()
    with _login_lock:
        attempts, until = _login_attempts.get(client, (0, 0))
        if until > now:
            return jsonify(error="Too many attempts. Wait a minute and try again."), 429
        if until:
            attempts, until = 0, 0
        supplied_pin = request.get_json(silent=True)
        supplied_pin = supplied_pin.get("pin", "") if isinstance(supplied_pin, dict) else ""
        with _pin_lock:
            pin_matches = isinstance(supplied_pin, str) and check_password_hash(_pin_hash, supplied_pin)
        if not pin_matches:
            attempts += 1
            _login_attempts[client] = (attempts, now + 60 if attempts >= 5 else 0)
            return jsonify(error="That pairing PIN isn't correct."), 401
        _login_attempts.pop(client, None)
    session.clear()
    session["authenticated"] = True
    return jsonify(ok=True)


@app.post("/api/logout")
@_authenticated
def logout():
    session.clear()
    return jsonify(ok=True)


@app.post("/api/pin")
@_authenticated
def change_pin():
    global _pin_hash, _pin_is_persisted
    payload = request.get_json(silent=True)
    payload = payload if isinstance(payload, dict) else {}
    current_pin = payload.get("current_pin")
    new_pin = payload.get("new_pin")
    confirm_pin = payload.get("confirm_pin")
    if not all(isinstance(value, str) for value in (current_pin, new_pin, confirm_pin)):
        return jsonify(error="Enter your current PIN and the new PIN twice."), 400
    if not new_pin.isdigit() or not 6 <= len(new_pin) <= 12:
        return jsonify(error="Your new PIN must contain 6 to 12 digits."), 400
    if not secrets.compare_digest(new_pin, confirm_pin):
        return jsonify(error="The new PIN entries do not match."), 400

    with _pin_lock:
        if not check_password_hash(_pin_hash, current_pin):
            return jsonify(error="Your current PIN isn't correct."), 401
        new_hash = generate_password_hash(new_pin)
        try:
            settings = _save_settings(new_hash, _credentials, _webauthn_user_id)
        except OSError:
            app.logger.exception("Could not save the new Sentinel PIN.")
            return jsonify(error="The new PIN could not be saved. Check the laptop's storage permissions."), 500
        _pin_hash = new_hash
        _pin_is_persisted = True
        _settings.update(settings)
    return jsonify(ok=True)


def _save_webauthn_challenge(name, challenge):
    encoded_challenge = _encode_bytes(challenge)
    created = int(time.time())
    with _webauthn_challenge_lock:
        expired = [
            value for value, (_, timestamp) in _webauthn_challenges.items()
            if created - timestamp > 300
        ]
        for value in expired:
            _webauthn_challenges.pop(value, None)
        _webauthn_challenges[encoded_challenge] = (name, created)
    session["webauthn_" + name] = {
        "challenge": encoded_challenge,
        "created": created,
    }


def _consume_webauthn_challenge(name):
    state = session.pop("webauthn_" + name, None)
    if not isinstance(state, dict):
        return None
    challenge = state.get("challenge")
    created = state.get("created")
    if not isinstance(challenge, str) or not isinstance(created, int) or int(time.time()) - created > 300:
        return None
    with _webauthn_challenge_lock:
        registered = _webauthn_challenges.pop(challenge, None)
    if registered != (name, created):
        return None
    try:
        return _decode_bytes(challenge)
    except (TypeError, ValueError):
        return None


def _login_is_locked(client, now):
    with _login_lock:
        attempts, until = _login_attempts.get(client, (0, 0))
        if until > now:
            return True
        if until:
            _login_attempts.pop(client, None)
        return False


def _record_login_failure(client, now):
    with _login_lock:
        attempts, _ = _login_attempts.get(client, (0, 0))
        attempts += 1
        _login_attempts[client] = (attempts, now + 60 if attempts >= 5 else 0)


@app.get("/api/passkeys/status")
def passkey_status():
    denied = _check_request()
    if denied:
        return denied
    return jsonify(enabled=bool(_credentials), secure=request.is_secure, count=len(_credentials))


@app.post("/api/passkeys/register/options")
@_authenticated
def passkey_registration_options():
    denied = _secure_webauthn_request()
    if denied:
        return denied
    if len(_credentials) >= 10:
        return jsonify(error="Sentinel can store up to 10 phone passkeys."), 400
    global _webauthn_user_id, _settings
    with _settings_lock:
        if _webauthn_user_id is None:
            _webauthn_user_id = _encode_bytes(secrets.token_bytes(32))
            try:
                _settings = _save_settings(
                    _pin_hash if _pin_is_persisted else None,
                    _credentials,
                    _webauthn_user_id,
                )
            except OSError:
                _webauthn_user_id = None
                app.logger.exception("Could not save the Sentinel passkey account.")
                return jsonify(error="Could not save passkey settings on the laptop."), 500
        options = generate_registration_options(
            rp_id=_rp_id(),
            rp_name="Sentinel",
            user_name="Sentinel owner",
            user_id=_decode_bytes(_webauthn_user_id),
            authenticator_selection=AuthenticatorSelectionCriteria(
                authenticator_attachment=AuthenticatorAttachment.PLATFORM,
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=_decode_bytes(item["id"]))
                for item in _credentials
            ],
        )
    _save_webauthn_challenge("registration", options.challenge)
    return jsonify(json.loads(options_to_json(options)))


@app.post("/api/passkeys/register/verify")
@_authenticated
def passkey_registration_verify():
    global _credentials, _settings
    denied = _secure_webauthn_request()
    if denied:
        return denied
    expected_challenge = _consume_webauthn_challenge("registration")
    if expected_challenge is None:
        return jsonify(error="Passkey setup expired. Start again."), 400
    credential_payload = request.get_json(silent=True)
    if not isinstance(credential_payload, dict):
        return jsonify(error="The phone sent an invalid passkey response."), 400
    try:
        verified = verify_registration_response(
            credential=credential_payload,
            expected_challenge=expected_challenge,
            expected_rp_id=_rp_id(),
            expected_origin=_expected_origin(),
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, TypeError, AttributeError):
        return jsonify(error="The phone could not verify this passkey. Try again."), 400
    credential = {
        "id": _encode_bytes(verified.credential_id),
        "public_key": _encode_bytes(verified.credential_public_key),
        "sign_count": verified.sign_count,
    }
    with _settings_lock:
        if any(item["id"] == credential["id"] for item in _credentials):
            return jsonify(error="This passkey is already registered."), 409
        updated_credentials = _credentials + [credential]
        try:
            _settings = _save_settings(
                _pin_hash if _pin_is_persisted else None,
                updated_credentials,
                _webauthn_user_id,
            )
        except OSError:
            app.logger.exception("Could not save the new Sentinel passkey.")
            return jsonify(error="Could not save the passkey on the laptop."), 500
        _credentials = updated_credentials
    return jsonify(ok=True, count=len(_credentials))


@app.post("/api/passkeys/remove")
@_authenticated
def remove_passkeys():
    global _credentials, _webauthn_user_id, _settings
    with _settings_lock:
        try:
            _settings = _save_settings(
                _pin_hash if _pin_is_persisted else None,
                [],
                None,
            )
        except OSError:
            app.logger.exception("Could not remove the Sentinel passkeys.")
            return jsonify(error="Could not remove passkeys from the laptop."), 500
        _credentials = []
        _webauthn_user_id = None
    return jsonify(ok=True)


@app.post("/api/passkeys/login/options")
def passkey_login_options():
    denied = _check_request()
    if denied:
        return denied
    now = time.monotonic()
    if _login_is_locked(request.remote_addr, now):
        return jsonify(error="Too many attempts. Wait a minute and try again."), 429
    denied = _secure_webauthn_request()
    if denied:
        return denied
    if not _credentials:
        return jsonify(error="Set up a phone passkey in Sentinel Settings first."), 400
    options = generate_authentication_options(
        rp_id=_rp_id(),
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=_decode_bytes(item["id"]))
            for item in _credentials
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    _save_webauthn_challenge("authentication", options.challenge)
    return jsonify(json.loads(options_to_json(options)))


@app.post("/api/passkeys/login/verify")
def passkey_login_verify():
    global _credentials, _settings
    denied = _check_request()
    if denied:
        return denied
    now = time.monotonic()
    client = request.remote_addr
    if _login_is_locked(client, now):
        return jsonify(error="Too many attempts. Wait a minute and try again."), 429
    denied = _secure_webauthn_request()
    if denied:
        return denied
    expected_challenge = _consume_webauthn_challenge("authentication")
    payload = request.get_json(silent=True)
    if expected_challenge is None or not isinstance(payload, dict):
        return jsonify(error="Passkey sign-in expired. Try again."), 400
    credential_id = payload.get("id")
    credential = next(
        (item for item in _credentials if isinstance(credential_id, str) and secrets.compare_digest(item["id"], credential_id)),
        None,
    )
    if credential is None:
        _record_login_failure(client, now)
        return jsonify(error="This phone passkey isn't registered."), 401
    try:
        verified = verify_authentication_response(
            credential=payload,
            expected_challenge=expected_challenge,
            expected_rp_id=_rp_id(),
            expected_origin=_expected_origin(),
            credential_public_key=_decode_bytes(credential["public_key"]),
            credential_current_sign_count=credential["sign_count"],
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, TypeError, AttributeError):
        _record_login_failure(client, now)
        return jsonify(error="The phone could not verify this passkey."), 401
    with _settings_lock:
        updated_credentials = [
            dict(item, sign_count=verified.new_sign_count) if item["id"] == credential["id"] else item
            for item in _credentials
        ]
        try:
            _settings = _save_settings(
                _pin_hash if _pin_is_persisted else None,
                updated_credentials,
                _webauthn_user_id,
            )
        except OSError:
            app.logger.exception("Could not save the Sentinel passkey sign-in state.")
            return jsonify(error="Could not update passkey settings on the laptop."), 500
        _credentials = updated_credentials
    with _login_lock:
        _login_attempts.pop(client, None)
    session.clear()
    session["authenticated"] = True
    return jsonify(ok=True)


@app.get("/api/status")
@_authenticated
def status():
    return jsonify(
        device=DEVICE_NAME,
        os=platform.system(),
        locked=_remote_lock_requested,
        siren=_siren_active,
    )


@app.post("/api/lock")
@_authenticated
def lock():
    global _remote_lock_requested
    try:
        lock_workstation()
    except (OSError, RuntimeError) as error:
        app.logger.warning("Lock command failed: %s", error)
        return jsonify(error=str(error)), 503
    _remote_lock_requested = True
    app.logger.info("Remote lock command accepted from %s", request.remote_addr)
    return jsonify(ok=True, message="Windows locked.")


@app.post("/api/siren")
@_authenticated
def siren():
    global _siren_active, _siren_thread
    if platform.system() != "Windows":
        return jsonify(error="The laptop siren is currently supported on Windows only."), 503
    payload = request.get_json(silent=True)
    active = payload.get("active") if isinstance(payload, dict) else None
    if not isinstance(active, bool):
        return jsonify(error="Choose whether to start or stop the siren."), 400
    thread_to_join = None
    with _siren_lock:
        if active and not _siren_active:
            _siren_stop.clear()
            _siren_active = True
            _siren_thread = threading.Thread(target=_play_siren, daemon=True)
            _siren_thread.start()
        elif not active and _siren_active:
            _siren_stop.set()
            thread_to_join = _siren_thread
    if thread_to_join:
        thread_to_join.join(timeout=1)
    with _siren_lock:
        is_active = _siren_active
    app.logger.info("Siren %s by %s", "started" if active else "stopped", request.remote_addr)
    return jsonify(ok=True, active=is_active)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    if not _pin_is_persisted:
        print(f"Sentinel initial PIN: {PIN}")
        print("Set your own PIN in Settings after connecting. Keep it private.")
    print("Open Sentinel only on a trusted private Wi-Fi network.")
    ssl_context = (TLS_CERT, TLS_KEY) if TLS_CERT else None
    if ssl_context:
        print("HTTPS is enabled. Use a certificate trusted by your phone for biometric passkeys.")
    app.run(host="0.0.0.0", port=8000, debug=False, threaded=True, ssl_context=ssl_context)
