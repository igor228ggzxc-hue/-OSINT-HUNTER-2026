import re
from pathlib import Path
from urllib.parse import urlparse
from ddgs import DDGS
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

BASE_DIR = Path(__file__).resolve().parent
MAX_QUERY_LENGTH = 180
MAX_RESULTS = 12
SOCIAL_SITES = ["instagram.com", "tiktok.com", "x.com", "youtube.com", "reddit.com", "github.com", "t.me", "facebook.com"]
app = FastAPI(title="OSINT Hunter Web", version="1.3.0")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")


def is_safe_query(query: str) -> bool:
    q = query.casefold()
    blocked = [
        r"\b(home address|адрес проживания|домашний адрес)\b",
        r"\b(phone number owner|владелец номера|пробив номера|номер телефона владельца)\b",
        r"\b(password|пароль|паспорт|passport|social security|ssn)\b",
        r"\b(live location|геолокация|местоположение человека|where does .* live)\b",
        r"\b(doxx|докс|слить данные|личные данные человека)\b",
    ]
    return not any(re.search(pattern, q) for pattern in blocked)


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html", context={
        "request": request, "results": [], "query": "", "error": None, "search_mode": "web"
    })


@app.post("/search", response_class=HTMLResponse)
def search(request: Request, query: str = Form(...), search_mode: str = Form("web")):
    query = query.strip()
    error = None
    results = []
    if not query:
        error = "Введите поисковый запрос."
    elif len(query) > MAX_QUERY_LENGTH:
        error = f"Запрос слишком длинный. Максимум {MAX_QUERY_LENGTH} символов."
    elif not is_safe_query(query):
        error = "Запрос направлен на поиск чувствительных персональных данных. Ищите публичные темы, организации, проекты и публикации."
    elif search_mode == "social" and not re.fullmatch(r"@?[A-Za-z0-9_.-]{2,64}", query):
        error = "Для поиска соцпрофилей укажите публичный никнейм (2–64 символа), без телефона, ФИО и других личных данных."
    elif search_mode not in ("web", "social"):
        error = "Неизвестный режим поиска."
    else:
        try:
            search_queries = ([f"site:{site} {query.lstrip('@')}" for site in SOCIAL_SITES] if search_mode == "social" else [query])
            seen = set()
            with DDGS(timeout=25) as ddgs:
                for search_query in search_queries:
                    for item in ddgs.text(search_query, max_results=2 if search_mode == "social" else MAX_RESULTS):
                        url = str(item.get("href") or "").strip()
                        parsed = urlparse(url)
                        if parsed.scheme not in ("http", "https") or not parsed.hostname or url in seen:
                            continue
                        seen.add(url)
                        results.append({
                            "title": str(item.get("title") or "Без названия")[:180],
                            "url": url, "snippet": str(item.get("body") or "")[:500],
                            "domain": parsed.hostname,
                            "source_type": "Публичный профиль / соцсеть" if search_mode == "social" else "Открытый веб-источник",
                        })
                        if len(results) >= MAX_RESULTS:
                            break
                    if len(results) >= MAX_RESULTS:
                        break
        except Exception:
            error = "Поисковый провайдер временно недоступен. Попробуйте позже."
    return templates.TemplateResponse(request=request, name="index.html", context={
        "request": request, "results": results, "query": query, "error": error, "search_mode": search_mode
    })


@app.get("/health")
def health():
    return {"status": "ok", "service": "osint-hunter-web", "version": "1.3.0"}
