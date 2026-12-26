# OSINT Hunter

Telegram bot for privacy-respecting research using public information.

## Features
- Search the public web with `/search query` (up to five results).
- Validate and normalize phone-number format. It does **not** identify the subscriber.
- Build a public Telegram profile link and ordinary web-search links for a username.
- Check the syntax of a public HTTP(S) URL.

## Commands
- `/start` or `/help` — show help.
- `/search NASA official website` — search public web results.
- `/phone +49123456789` — validate phone-number format only.
- `/username public_handle` — show public profile and search links.
- `/url https://example.com` — check URL syntax only.

## Safety and privacy
Use search for public topics, organizations, and information already made public. Do not use it to find private addresses, live locations, hidden personal information, or to identify private individuals. Search results are unverified leads, not proof of identity or fact.

The bot does not:
- identify private individuals or reveal home addresses or live locations;
- access private groups, private accounts, or non-public data;
- bypass privacy settings, collect credentials, or facilitate account takeover.

A matching username or search result is not proof of identity. Phone-number validation only checks numbering-plan plausibility; it does not reveal who owns a number. URL checking validates syntax only; it does not certify website safety.

## Run locally
1. Install Python 3.10 or newer.
2. Install dependencies: `pip install -r requirements.txt`.
3. Set `TELEGRAM_BOT_TOKEN` and, for webhook deployment, `WEBHOOK_SECRET` and `RENDER_EXTERNAL_URL`.
4. Run: `python bot.py`.

Never commit your real token or the `.env` file.


## OSINT Hunter Web (personal instance)

A separate FastAPI web app lives in `webapp/`. It does not change the Telegram bot service.

### Web features
- Password-protected personal workspace (HTTP Basic over the hosting provider's HTTPS endpoint).
- Public-source web search.
- Consent-confirmed case creation using a subject alias.
- Add and organize public source links in each case.
- Temporary text extraction from TXT, PDF, and DOCX uploads (maximum 5 MB). Uploaded files and extracted text are not stored in the database.
- PDF export of case notes and source links.

### Deploy the web app on Render
1. In Render, create a **new Blueprint instance** from this repository.
2. Select `render-web.yaml` as the Blueprint file (keep the existing `render.yaml` for the Telegram bot).
3. Set `OSINT_WEB_PASSWORD` to a long, unique password in the web service Environment settings. Do not share it or commit it.
4. Deploy and open the web service URL. The username defaults to `admin`; you can change `OSINT_WEB_USER` in Environment settings.
5. The `/health` endpoint should return a small JSON status response.

For local development:
```bash
pip install -r requirements-web.txt
OSINT_WEB_PASSWORD='choose-a-long-password' uvicorn webapp.main:app --reload
```

**Storage note:** the default SQLite database is stored at `/tmp/osint_hunter.sqlite3`. Render Free filesystems are ephemeral, so case records may be lost after a restart or redeploy. Do not upload highly sensitive documents; document text is displayed for review only and is not retained.

Only process information you are legally authorized to review and have consent to handle. This app is not designed to access private databases, bypass access controls, or expose hidden personal information.
