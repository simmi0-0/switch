# Sentinel

Sentinel is a Python-hosted, phone-friendly local web app for remotely locking a Windows laptop and sounding its speaker siren. It does **not** use Bluetooth.

## Run it on the laptop

1. Install Python 3.10 or newer.
2. Open PowerShell in this project folder and install the dependency:

   ```powershell
   python -m pip install -r requirements.txt
   ```

3. For biometric sign-in, use a local certificate tool such as `mkcert` to issue a certificate for the laptop's stable Wi-Fi IP. Install/trust its root certificate on the phone, then configure the generated certificate and key paths:

   ```powershell
   $env:SENTINEL_TLS_CERT = "C:\path\to\laptop-ip.pem"
   $env:SENTINEL_TLS_KEY = "C:\path\to\laptop-ip-key.pem"
   ```

4. Start Sentinel:

   ```powershell
   python app.py
   ```

5. Keep that terminal and the laptop awake. On first start, Sentinel prints an initial PIN in the terminal. Connect with it, then set your own PIN under **Settings → Security** on your phone.

## Connect your phone

This build is for devices on the **same private Wi-Fi network**. It does not work over mobile data or when your phone and laptop are on different networks.

1. With Sentinel running, use `ipconfig` in PowerShell to find the laptop's Wi-Fi **IPv4 Address**.
2. On your phone, open `http://<laptop-ip>:8000` for PIN-only use, or `https://<laptop-ip>:8000` when HTTPS is configured (for example, `https://192.168.1.25:8000`).
3. On first setup, enter the initial PIN shown in the laptop's terminal; after that, enter your saved PIN.
4. With HTTPS enabled, under **Settings → Security**, choose **Set up phone passkey** and follow the phone's biometric prompt. Sign-in then offers **Unlock with phone biometrics**.
5. If Windows Firewall prompts you, allow Python on **private networks only**.

Bluetooth is not used. The laptop must remain powered on, awake, connected to Wi-Fi, and running Sentinel. The **Lock my laptop now** button sends Windows' lock command. The **Activate siren** button plays a repeating tone on the laptop for up to 30 seconds; you can stop it sooner from the phone.

## Security and limitations

- Your chosen PIN stays the same across restarts and is stored on the laptop as a one-way password hash. Change it from **Settings → Security** while signed in. The initial terminal PIN is only for the first setup. Keep your PIN private; five incorrect attempts from a device trigger a one-minute lockout.
- Biometric sign-in uses WebAuthn platform passkeys, so the biometric check happens on the phone; Sentinel never receives face or fingerprint data. Browsers require HTTPS for this feature. A self-signed/untrusted certificate is not enough: the phone must trust the certificate, and its subject alternative name must match the laptop address used in the browser. Use a stable laptop address, and keep the certificate private key secure.
- The phone's operating system may offer its device PIN as a fallback to biometrics; Sentinel cannot require a specific biometric modality.
- Configure `SENTINEL_TLS_CERT` and `SENTINEL_TLS_KEY` together to serve HTTPS. Without them Sentinel stays on HTTP and uses PIN sign-in only. This app uses Flask's development server, so HTTPS here is for a trusted private network, not a production or internet-facing deployment.
- This is a personal local-network prototype using Flask's development server (HTTP by default, optional HTTPS for passkeys). Use it only on a trusted private Wi-Fi network. Do not port-forward it or expose it to the internet.
- This version does not monitor Windows sign-in attempts, send push notifications, provide cloud login, or work remotely over the internet. The example activity in the dashboard is sample content.
- The remote lock and siren currently require Windows. A computer that is asleep, shut down, disconnected, or not running Sentinel cannot receive commands.
- For access from anywhere, a production version needs a deployed, authenticated cloud relay, encrypted connections, secure device pairing, and a laptop companion that maintains an outbound connection. Do not make this development server public.

Stop Sentinel with **Ctrl+C** in its terminal.
