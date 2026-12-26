import ipaddress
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

_login_attempts = {}
_login_lock = threading.Lock()
_siren_stop = threading.Event()
_siren_thread = None
_siren_lock = threading.Lock()
_siren_active = False
_remote_lock_requested = False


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
        if not isinstance(supplied_pin, str) or not secrets.compare_digest(supplied_pin, PIN):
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
    print(f"Sentinel pairing PIN: {PIN}")
    print("Keep this PIN private. Open Sentinel only on a trusted private Wi-Fi network.")
    app.run(host="0.0.0.0", port=8000, debug=False, threaded=True)
