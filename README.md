# RAUF SafeGuard Relay

Zero-dependency Node.js relay server for the RAUF SafeGuard Android app (consent-based remote support).

## Endpoints

- `GET /` or `GET /api/ping` — health check
- `POST /api/register`
- `POST /api/pair/code`, `/api/pair/connect`, `/api/pair/respond`, `/api/pair/unpair`
- `GET /api/pair/wait`, `/api/pair/status`
- `POST /api/command`, `/api/target/update`
- `GET /api/target/poll`, `/api/controller/poll`

State is kept in memory. Restarting the service requires pairing again.

## Run locally

```bash
node server.js
# or
PORT=8080 node server.js
```

## Deploy

This repository contains `render.yaml` for Render (free plan, Singapore region):

1. Render Dashboard → New → Blueprint → select this repository → Apply.
2. Copy the `https://...onrender.com` URL into both phones' RAUF SafeGuard setup screen.

Do not use this relay for hidden surveillance. The Android app requires visible consent and an ongoing red session notification while screen, microphone or camera is shared.
