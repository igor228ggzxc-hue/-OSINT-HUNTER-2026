import logging
import os
import re
from urllib.parse import quote, urlparse

import phonenumbers
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

TOKEN = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
WEBHOOK_SECRET = (os.getenv("WEBHOOK_SECRET") or "").strip()
PUBLIC_URL = (os.getenv("RENDER_EXTERNAL_URL") or "").strip().rstrip("/")


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "🕵️ OSINT Hunter\n\n"
        "Инструменты для законного поиска по открытым источникам.\n"
        "Команды:\n"
        "/phone +49123456789 — проверить формат номера без поиска владельца\n"
        "/username имя — ссылка на публичный Telegram-профиль и поисковые ссылки\n"
        "/url https://example.com — проверить формат публичной ссылки\n"
        "/help — помощь\n\n"
        "Бот не устанавливает личность, адрес или местоположение человека "
        "и не обходит настройки приватности."
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await start(update, context)


async def phone(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text("Использование: /phone +49123456789")
        return

    raw = " ".join(context.args).strip()
    try:
        number = phonenumbers.parse(raw, None)
        valid = phonenumbers.is_valid_number(number)
        possible = phonenumbers.is_possible_number(number)
        formatted = phonenumbers.format_number(
            number, phonenumbers.PhoneNumberFormat.INTERNATIONAL
        )
        await update.message.reply_text(
            f"Номер: {formatted}\n"
            f"Возможный формат: {'да' if possible else 'нет'}\n"
            f"Соответствует плану нумерации: {'да' if valid else 'нет'}\n\n"
            "Это только техническая проверка формата. Бот не определяет владельца."
        )
    except phonenumbers.NumberParseException:
        await update.message.reply_text(
            "Не удалось разобрать номер. Укажи международный формат, например +49123456789."
        )


async def username(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text("Использование: /username имя")
        return

    handle = context.args[0].strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", handle):
        await update.message.reply_text(
            "Некорректный формат. Используй 5–32 символа: латинские буквы, цифры или _."
        )
        return

    safe = quote(handle, safe="")
    query = quote(f'"{handle}"')
    await update.message.reply_text(
        f"Публичная ссылка Telegram: https://t.me/{safe}\n"
        f"Поиск в интернете: https://www.google.com/search?q={query}\n"
        f"Поиск в Bing: https://www.bing.com/search?q={query}\n\n"
        "Ссылки открывают обычный публичный поиск. Совпадение имени не доказывает, "
        "что найденные страницы принадлежат одному человеку."
    )


async def url_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text("Использование: /url https://example.com")
        return

    raw = context.args[0].strip()
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        await update.message.reply_text(
            "Нужна корректная публичная ссылка с http:// или https://."
        )
        return

    await update.message.reply_text(
        f"Синтаксис ссылки выглядит корректно.\n"
        f"Домен: {parsed.hostname}\n"
        f"Схема: {parsed.scheme}\n\n"
        "Бот пока не проверяет содержимое сайта и не гарантирует его безопасность."
    )


def main() -> None:
    if not TOKEN:
        raise RuntimeError("Не задан TELEGRAM_BOT_TOKEN в переменных окружения.")
    if not WEBHOOK_SECRET:
        raise RuntimeError("Не задан WEBHOOK_SECRET в переменных окружения.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", WEBHOOK_SECRET):
        raise RuntimeError("WEBHOOK_SECRET должен содержать только буквы, цифры, _ или -.")
    if not PUBLIC_URL:
        raise RuntimeError("Render не передал RENDER_EXTERNAL_URL.")

    app = Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(CommandHandler("phone", phone))
    app.add_handler(CommandHandler("username", username))
    app.add_handler(CommandHandler("url", url_command))

    logger.info("Starting OSINT Hunter webhook")
    app.run_webhook(
        listen="0.0.0.0",
        port=int(os.getenv("PORT", "10000")),
        url_path="telegram",
        webhook_url=f"{PUBLIC_URL.rstrip('/')}/telegram",
        secret_token=WEBHOOK_SECRET,
        allowed_updates=Update.ALL_TYPES,
    )


if __name__ == "__main__":
    main()
