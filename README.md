# Sentinel

Sentinel is a Python-hosted, phone-friendly local web app for remotely locking a Windows laptop and sounding its speaker siren. It does **not** use Bluetooth.

## Run it on the laptop

1. Install Python 3.10 or newer.
2. Open PowerShell in this project folder and install the dependency:

   ```powershell
   python -m pip install -r requirements.txt
   ```

3. Start Sentinel:

   ```powershell
   python app.py
   ```

4. Keep that terminal and the laptop awake. Sentinel prints an 8-digit pairing PIN in the terminal each time it starts.

## Connect your phone

This build is for devices on the **same private Wi-Fi network**. It does not work over mobile data or when your phone and laptop are on different networks.

1. With Sentinel running, use `ipconfig` in PowerShell to find the laptop's Wi-Fi **IPv4 Address**.
2. On your phone, open `http://<laptop-ip>:8000` (for example, `http://192.168.1.25:8000`).
3. Enter the pairing PIN shown in the laptop's terminal.
4. If Windows Firewall prompts you, allow Python on **private networks only**.

Bluetooth is not used. The laptop must remain powered on, awake, connected to Wi-Fi, and running Sentinel. The **Lock my laptop now** button sends Windows' lock command. The **Activate siren** button plays a repeating tone on the laptop for up to 30 seconds; you can stop it sooner from the phone.

## Security and limitations

- The PIN changes each time Sentinel starts. Keep it private; five incorrect attempts from a device trigger a one-minute lockout.
- This is a personal local-network prototype using Flask's development server over HTTP. Use it only on a trusted private Wi-Fi network. Do not port-forward it or expose it to the internet.
- This version does not monitor sign-in attempts, send push notifications, provide cloud login, work remotely over the internet, or persistently store activity/settings. The example activity in the dashboard is sample content.
- The remote lock and siren currently require Windows. A computer that is asleep, shut down, disconnected, or not running Sentinel cannot receive commands.
- For access from anywhere, a production version needs a deployed, authenticated cloud relay, encrypted connections, secure device pairing, and a laptop companion that maintains an outbound connection. Do not make this development server public.

Stop Sentinel with **Ctrl+C** in its terminal.
