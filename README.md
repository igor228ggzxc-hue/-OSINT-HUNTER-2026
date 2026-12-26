# OSINT Hunter

Telegram bot for basic, privacy-respecting research using public information.

## Features
- Validate and normalize phone-number format. It does **not** identify the subscriber.
- Build a public Telegram profile link and ordinary web-search links for a username.
- Check the syntax of a public HTTP(S) URL.

## Safety and privacy
This project is for lawful use of public sources only. It does not:
- identify private individuals or reveal home addresses or live locations;
- access private groups, private accounts, or non-public data;
- bypass privacy settings, collect credentials, or facilitate account takeover.

A matching username or search result is not proof of identity. Phone-number validation only checks numbering-plan plausibility; it does not reveal who owns a number.

## Run locally
1. Install Python 3.10 or newer.
2. Install dependencies: `pip install -r requirements.txt`.
3. Copy `.env.example` to `.env` and set `TELEGRAM_BOT_TOKEN`.
4. Export the variable (or load `.env` with your preferred environment manager):
   - macOS/Linux: `export TELEGRAM_BOT_TOKEN="..."`
   - PowerShell: `$env:TELEGRAM_BOT_TOKEN="..."`
5. Run: `python bot.py`.

Never commit your real token or the `.env` file.
