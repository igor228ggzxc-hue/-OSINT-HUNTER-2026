import hmac
import os
import re
import sqlite3
import unicodedata
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse

from ddgs import DDGS
from docx import Document
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from starlette.middleware.sessions import SessionMiddleware
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pypdf import PdfReader
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = os.getenv("OSINT_DB_PATH", "/tmp/osint_hunter.sqlite3")
APP_PASSWORD = os.getenv("OSINT_WEB_PASSWORD", "")
APP_USER = os.getenv("OSINT_WEB_USER", "admin")
MAX_QUERY_LENGTH = 180
MAX_RESULTS = 12
SOCIAL_SITES = ["instagram.com", "tiktok.com", "x.com", "youtube.com", "reddit.com", "github.com", "t.me", "facebook.com"]
MAX_UPLOAD_BYTES = 5 * 1024 * 1024

app = FastAPI(title="OSINT Hunter Web", version="1.2.0")
app.add_middleware(SessionMiddleware, secret_key=os.getenv("OSINT_SESSION_SECRET") or APP_PASSWORD or "temporary-login-disabled", https_only=True, same_site="lax", max_age=60 * 60 * 8)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")
security = HTTPBasic()


def db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                subject_alias TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                url TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("PRAGMA foreign_keys = ON")


init_db()


def require_login(request: Request) -> str:
    if not APP_PASSWORD:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Вход временно недоступен: администратор не настроил пароль.",
        )
    username = request.session.get("username")
    if not username or not hmac.compare_digest(str(username), APP_USER):
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": "/login"},
        )
    return username


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str = ""):
    if request.session.get("username") == APP_USER:
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(request=request, name="login.html", context={"request": request, "error": error})


@app.post("/login", response_class=HTMLResponse)
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    if not APP_PASSWORD:
        return templates.TemplateResponse(request=request, name="login.html", context={
            "request": request,
            "error": "Вход временно недоступен. Пароль сервера ещё не настроен.",
        }, status_code=503)
    user_ok = hmac.compare_digest(username.strip(), APP_USER)
    password_ok = hmac.compare_digest(password, APP_PASSWORD)
    if not (user_ok and password_ok):
        return templates.TemplateResponse(request=request, name="login.html", context={
            "request": request,
            "error": "Неверный логин или пароль. Проверьте раскладку и попробуйте ещё раз.",
        }, status_code=401)
    request.session.clear()
    request.session["username"] = APP_USER
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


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


def page_context(request, **extra):
    with db() as conn:
        cases = conn.execute(
            "SELECT id, title, subject_alias, created_at FROM cases ORDER BY id DESC"
        ).fetchall()
    return {"request": request, "cases": cases, "results": [], "query": "", "error": None,
            "doc_preview": None, **extra}


@app.get("/", response_class=HTMLResponse)
def home(request: Request, _: str = Depends(require_login)):
    return templates.TemplateResponse(request=request, name="index.html", context=page_context(request))


@app.post("/search", response_class=HTMLResponse)
def search(request: Request, query: str = Form(...), search_mode: str = Form("web"), _: str = Depends(require_login)):
    query = query.strip()
    error = None
    results = []
    if not query:
        error = "Введите поисковый запрос."
    elif len(query) > MAX_QUERY_LENGTH:
        error = f"Запрос слишком длинный. Максимум {MAX_QUERY_LENGTH} символов."
    elif not is_safe_query(query):
        error = ("Запрос направлен на поиск чувствительных персональных данных. "
                 "Ищите публичные темы, организации, проекты и публикации.")
    elif search_mode == "social" and not re.fullmatch(r"@?[A-Za-z0-9_.-]{2,64}", query):
        error = "Для поиска соцпрофилей укажите публичный никнейм (2–64 символа), без телефона, ФИО и других личных данных."
    elif search_mode not in ("web", "social"):
        error = "Неизвестный режим поиска."
    else:
        try:
            search_queries = ([f"site:{site} {query.lstrip(chr(64))}" for site in SOCIAL_SITES] if search_mode == "social" else [query])
            seen = set()
            with DDGS(timeout=25) as ddgs:
                for search_query in search_queries:
                    for item in ddgs.text(search_query, max_results=2 if search_mode == "social" else MAX_RESULTS):
                        url = str(item.get("href") or "").strip()
                        parsed = urlparse(url)
                        if parsed.scheme not in ("http", "https") or not parsed.hostname or url in seen:
                            continue
                        seen.add(url)
                        results.append({"title": str(item.get("title") or "Без названия")[:180], "url": url, "snippet": str(item.get("body") or "")[:500], "domain": parsed.hostname, "source_type": "Публичный профиль / соцсеть" if search_mode == "social" else "Открытый веб-источник"})
                        if len(results) >= MAX_RESULTS:
                            break
                    if len(results) >= MAX_RESULTS:
                        break
        except Exception:
            error = "Поисковый провайдер временно недоступен. Попробуйте позже."
    return templates.TemplateResponse(request=request, name="index.html", context=page_context(request, results=results, query=query, error=error, search_mode=search_mode))


@app.post("/cases")
def create_case(
    title: str = Form(...),
    subject_alias: str = Form(...),
    notes: str = Form(""),
    consent: str = Form(...),
    _: str = Depends(require_login),
):
    title, subject_alias, notes = title.strip(), subject_alias.strip(), notes.strip()
    if consent not in ("on", "true", "yes"):
        raise HTTPException(status_code=400, detail="Подтвердите наличие согласия.")
    if not title or not subject_alias or len(title) > 100 or len(subject_alias) > 80:
        raise HTTPException(status_code=400, detail="Проверьте название дела и псевдоним.")
    if len(notes) > 3000:
        raise HTTPException(status_code=400, detail="Заметки слишком длинные.")
    with db() as conn:
        conn.execute(
            "INSERT INTO cases(title, subject_alias, notes, created_at) VALUES (?, ?, ?, ?)",
            (title, subject_alias, notes, datetime.now(timezone.utc).isoformat()),
        )
    return RedirectResponse("/", status_code=303)


@app.post("/cases/{case_id}/sources")
def add_source(
    case_id: int,
    title: str = Form(...),
    url: str = Form(...),
    notes: str = Form(""),
    _: str = Depends(require_login),
):
    title, url, notes = title.strip(), url.strip(), notes.strip()
    parsed = urlparse(url)
    if not title or len(title) > 160 or parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Укажите название и корректную http(s)-ссылку.")
    if len(notes) > 1000:
        raise HTTPException(status_code=400, detail="Заметка слишком длинная.")
    with db() as conn:
        exists = conn.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Дело не найдено.")
        conn.execute(
            "INSERT INTO sources(case_id, title, url, notes, created_at) VALUES (?, ?, ?, ?, ?)",
            (case_id, title, url, notes, datetime.now(timezone.utc).isoformat()),
        )
    return RedirectResponse("/", status_code=303)


def extract_document(filename: str, data: bytes) -> str:
    suffix = Path(filename or "").suffix.lower()
    if suffix == ".txt":
        text = data.decode("utf-8-sig", errors="replace")
    elif suffix == ".pdf":
        reader = PdfReader(BytesIO(data))
        text = "\n".join((page.extract_text() or "") for page in reader.pages[:30])
    elif suffix == ".docx":
        document = Document(BytesIO(data))
        text = "\n".join(p.text for p in document.paragraphs)
    else:
        raise ValueError("Поддерживаются только TXT, PDF и DOCX.")
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text[:12000]


@app.post("/cases/{case_id}/documents", response_class=HTMLResponse)
async def analyze_document(
    request: Request,
    case_id: int,
    document: UploadFile = File(...),
    _: str = Depends(require_login),
):
    with db() as conn:
        case = conn.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        raise HTTPException(status_code=404, detail="Дело не найдено.")
    data = await document.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Максимальный размер файла — 5 МБ.")
    try:
        extracted = extract_document(document.filename or "", data)
        if not extracted:
            extracted = "Текст не извлечён. Возможно, PDF содержит только сканы; OCR не выполняется."
        preview = {"case_id": case_id, "filename": Path(document.filename or "document").name,
                   "text": extracted}
    except Exception as exc:
        preview = {"case_id": case_id, "filename": Path(document.filename or "document").name,
                   "text": f"Не удалось прочитать файл: {str(exc)[:240]}"}
    # The uploaded bytes and extracted text are not written to disk or database.
    return templates.TemplateResponse(request=request, name="index.html", context=page_context(request, doc_preview=preview))


def latin_safe(value: str) -> str:
    translit = str.maketrans({
        "А":"A","Б":"B","В":"V","Г":"G","Д":"D","Е":"E","Ё":"Yo","Ж":"Zh","З":"Z","И":"I","Й":"Y",
        "К":"K","Л":"L","М":"M","Н":"N","О":"O","П":"P","Р":"R","С":"S","Т":"T","У":"U","Ф":"F",
        "Х":"Kh","Ц":"Ts","Ч":"Ch","Ш":"Sh","Щ":"Shch","Ъ":"","Ы":"Y","Ь":"","Э":"E","Ю":"Yu","Я":"Ya",
        "а":"a","б":"b","в":"v","г":"g","д":"d","е":"e","ё":"yo","ж":"zh","з":"z","и":"i","й":"y",
        "к":"k","л":"l","м":"m","н":"n","о":"o","п":"p","р":"r","с":"s","т":"t","у":"u","ф":"f",
        "х":"kh","ц":"ts","ч":"ch","ш":"sh","щ":"shch","ъ":"","ы":"y","ь":"","э":"e","ю":"yu","я":"ya",
    })
    value = value.translate(translit)
    value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")
    return value.replace("\r", " ").replace("\n", " ")[:180]


@app.get("/cases/{case_id}/report.pdf")
def export_report(case_id: int, _: str = Depends(require_login)):
    with db() as conn:
        case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="Дело не найдено.")
        sources = conn.execute(
            "SELECT * FROM sources WHERE case_id = ? ORDER BY id", (case_id,)
        ).fetchall()

    output = BytesIO()
    pdf = canvas.Canvas(output, pagesize=A4)
    width, height = A4
    y = height - 55

    def line(label, value=""):
        nonlocal y
        text = latin_safe(f"{label} {value}")
        pdf.setFont("Helvetica", 10)
        pdf.drawString(48, y, text)
        y -= 18
        if y < 65:
            pdf.showPage()
            y = height - 55

    pdf.setTitle(f"OSINT Hunter Case {case_id}")
    pdf.setFont("Helvetica-Bold", 17)
    pdf.drawString(48, y, "OSINT HUNTER - CASE REPORT")
    y -= 32
    line("Case:", case["title"])
    line("Subject alias:", case["subject_alias"])
    line("Created (UTC):", case["created_at"])
    y -= 8
    line("Notes:", case["notes"] or "-")
    y -= 10
    line("PUBLIC SOURCES:")
    for source in sources:
        line("-", source["title"])
        line("URL:", source["url"])
        if source["notes"]:
            line("Note:", source["notes"])
    y -= 12
    line("NOTICE:", "Sources are leads; independently verify accuracy and context.")
    pdf.save()
    output.seek(0)
    return StreamingResponse(
        output,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="osint-case-{case_id}.pdf"'},
    )


@app.get("/health")
def health():
    return {"status": "ok", "service": "osint-hunter-web", "version": "1.1.0"}
