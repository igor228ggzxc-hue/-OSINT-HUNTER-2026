import hmac
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from ddgs import DDGS
from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

BASE_DIR = Path(__file__).resolve().parent
APP_PASSWORD = os.getenv("OSINT_WEB_PASSWORD", "")
APP_USER = os.getenv("OSINT_WEB_USER", "admin")
MAX_QUERY_LENGTH = 180
MAX_RESULTS = 6

app = FastAPI(title="OSINT Hunter Web", version="1.0.0")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")
security = HTTPBasic()


def require_login(credentials: HTTPBasicCredentials = Depends(security)) -> str:
    if not APP_PASSWORD:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Set OSINT_WEB_PASSWORD in the service environment.",
        )
    user_ok = hmac.compare_digest(credentials.username, APP_USER)
    password_ok = hmac.compare_digest(credentials.password, APP_PASSWORD)
    if not (user_ok and password_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


def is_safe_query(query: str) -> bool:
    q = query.casefold()
    # Do not facilitate lookups of private contact/location/identity data.
    blocked = [
        r"\b(home address| домашн\w* адрес|адрес проживания|домашний адрес)\b",
        r"\b(phone number owner|владелец номера|пробив номера|номер телефона владельца)\b",
        r"\b(password|пароль|паспорт|passport|social security|ssn)\b",
        r"\b(live location|геолокация|местоположение человека|where does .* live)\b",
        r"\b(doxx|докс|слить данные|личные данные человека)\b",
    ]
    return not any(re.search(pattern, q) for pattern in blocked)


@app.get("/", response_class=HTMLResponse)
def home(request: Request, _: str = Depends(require_login)):
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "results": [], "query": "", "error": None},
    )


@app.post("/search", response_class=HTMLResponse)
def search(
    request: Request,
    query: str = Form(...),
    _: str = Depends(require_login),
):
    query = query.strip()
    error = None
    results = []

    if not query:
        error = "Введите поисковый запрос."
    elif len(query) > MAX_QUERY_LENGTH:
        error = f"Запрос слишком длинный. Максимум {MAX_QUERY_LENGTH} символов."
    elif not is_safe_query(query):
        error = (
            "Этот запрос направлен на поиск чувствительных персональных данных. "
            "Используйте поиск для публичных тем, организаций, проектов и публикаций."
        )
    else:
        try:
            # Synchronous provider call; FastAPI runs this endpoint in a worker thread.
            with DDGS(timeout=20) as ddgs:
                for item in ddgs.text(query, max_results=MAX_RESULTS):
                    url = str(item.get("href") or "").strip()
                    parsed = urlparse(url)
                    if parsed.scheme not in ("http", "https") or not parsed.hostname:
                        continue
                    results.append({
                        "title": str(item.get("title") or "Без названия")[:180],
                        "url": url,
                        "snippet": str(item.get("body") or "")[:500],
                        "domain": parsed.hostname,
                    })
        except Exception:
            error = "Поисковый провайдер временно недоступен. Попробуйте позже."

    return templates.TemplateResponse(
        "index.html",
        {"request": request, "results": results, "query": query, "error": error},
    )


@app.get("/health")
def health():
    return {"status": "ok", "service": "osint-hunter-web", "version": "1.0.0"}
