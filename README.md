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
