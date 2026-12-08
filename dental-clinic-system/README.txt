DENTAL CLINIC WEB SYSTEM (online version)

DEPLOY ONLINE (any host that runs Docker or Python and has a PERSISTENT DISK)
Render:  push this folder to a GitHub repo -> New > Blueprint (uses render.yaml) -> set CLINIC_ADMIN_PW -> deploy.
Other hosts (Railway, Fly.io, a VPS): build the Dockerfile, mount a persistent volume at /data, set env CLINIC_ADMIN_PW (first admin password), and keep TRUST_PROXY=1.
Plain VPS without Docker:  DATA_DIR=/var/clinic TRUST_PROXY=1 CLINIC_ADMIN_PW=... python3 server.py   behind Caddy/nginx for HTTPS.
Then open your https:// address. Sign in as "admin" with CLINIC_ADMIN_PW, change it under Staff, and create staff logins.

IMPORTANT: data is one SQLite file (clinic.db in DATA_DIR). Without a persistent disk it is erased on every redeploy.
Use Staff > Download backup regularly. Only set TRUST_PROXY=1 when the host provides HTTPS in front of the app.

LOCAL USE:  python3 server.py  -> http://localhost:8000
Reset a password: python3 server.py setpw <username>
