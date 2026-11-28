# Quick Start

## Step 1 — Start the server (Terminal 1)

```bash
pip install -r requirements.txt
python app.py
```

Wait until you see:

```
[UDP] Server: 127.0.0.1:5000
[WEB] Interface: http://127.0.0.1:5000
[LOGIN] User: admin (password: ADMIN_PASSWORD, or the random one printed on first start)
```

Keep this terminal open.

## Step 2 — Start the agent (Terminal 2)

```bash
python agent.py
```

You will see:

```
Choose mode:
1. Run TAP 1 only (Security Scan - One Time)
2. Run TAP 2 only (Live Network Monitor)
3. Interactive Mode (Both TAPs with commands)
```

- `1` — one-time security scan (sends the report once)
- `2` — live network monitoring (streams packets)
- `3` — interactive mode (both)

## Step 3 — Open the web console

1. Open your browser (Chrome, Firefox, Edge)
2. Go to http://127.0.0.1:5000
3. Sign in as **admin**. The password is your `ADMIN_PASSWORD`, or the random one printed once in the console on first start (see `.env.example`).

## What to try first

1. Run TAP 1 → open **Security Scans** and click the eye icon.
2. Run TAP 2 → watch **Network Traffic** and **Dashboard** update live.
3. Open **Attack Lab** and run a simulation against localhost.
4. Open **Response Center** and run a remediation command.
