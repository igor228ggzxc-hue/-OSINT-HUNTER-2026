import io
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from ddgs import DDGS
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfbase import pdfmetrics
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from unidecode import unidecode
from xml.sax.saxutils import escape

BASE_DIR = Path(__file__).resolve().parent
MAX_QUERY_LENGTH = 180
MAX_RESULTS = 12
SOCIAL_SITES = ["instagram.com", "tiktok.com", "x.com", "youtube.com", "reddit.com", "github.com", "t.me", "facebook.com"]
app = FastAPI(title="OSINT Hunter Web", version="1.4.0")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")


def detect_input(value: str) -> tuple[str, str, str]:
    value = value.strip()
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
        return "email", "Email", f'"{value}"'
    if re.fullmatch(r"(?:\+?[\d\s().-]){7,20}", value) and sum(ch.isdigit() for ch in value) >= 7:
        normalized = re.sub(r"\s+", " ", value)
        return "phone", "Телефон", f'"{normalized}"'
    if re.fullmatch(r"https?://\S+|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:/\S*)?", value, re.I):
        url = value if "://" in value else "https://" + value
        host = urlparse(url).hostname or value
        return "domain", "Сайт / домен", f'"{host}"'
    if re.fullmatch(r"@[A-Za-z0-9_.-]{2,64}", value):
        handle = value.lstrip("@")
        return "username", "Никнейм", f'"{handle}"'
    if re.fullmatch(r"[A-Za-z0-9_.-]{2,64}", value) and not value.isdigit():
        return "username", "Возможный никнейм", f'"{value}"'
    return "person", "Имя / текстовый запрос", f'"{value}"'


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


def collect_results(query: str, mode: str = "auto") -> tuple[str, str, list]:
    kind, label, detected_query = detect_input(query)
    if mode == "social":
        kind, label = "username", "Публичный никнейм"
    if kind == "username":
        search_queries = [f"site:{site} {detected_query}" for site in SOCIAL_SITES]
        source_label = "Публичный профиль / соцсеть"
    elif kind == "email":
        search_queries = [f'{detected_query} (contact OR публикация OR упоминание)']
        source_label = "Публичное упоминание email"
    elif kind == "phone":
        search_queries = [f'{detected_query} (публикация OR объявление OR контакт)']
        source_label = "Публичное упоминание номера"
    elif kind == "domain":
        host = urlparse(query if "://" in query else "https://" + query).hostname or query
        search_queries = [f'"{host}"']
        source_label = "Публичное упоминание сайта / домена"
    else:
        search_queries = [f'{detected_query} (публикация OR интервью OR статья OR профиль)']
        source_label = "Публичное упоминание / веб-страница"

    results, seen = [], set()
    with DDGS(timeout=25) as ddgs:
        for search_query in search_queries:
            for item in ddgs.text(search_query, max_results=2 if kind == "username" else MAX_RESULTS):
                url = str(item.get("href") or "").strip()
                parsed = urlparse(url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname or url in seen:
                    continue
                seen.add(url)
                results.append({
                    "title": str(item.get("title") or "Без названия")[:180],
                    "url": url,
                    "snippet": str(item.get("body") or "")[:700],
                    "domain": parsed.hostname,
                    "source_type": source_label,
                })
                if len(results) >= MAX_RESULTS:
                    break
            if len(results) >= MAX_RESULTS:
                break
    return kind, label, results


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html", context={
        "request": request, "results": [], "query": "", "error": None,
        "detected_label": None, "detected_kind": None
    })


@app.post("/search", response_class=HTMLResponse)
def search(request: Request, query: str = Form(...)):
    query = query.strip()
    error, results, detected_label, detected_kind = None, [], None, None
    if not query:
        error = "Введите поисковый запрос."
    elif len(query) > MAX_QUERY_LENGTH:
        error = f"Запрос слишком длинный. Максимум {MAX_QUERY_LENGTH} символов."
    elif not is_safe_query(query):
        error = "Запрос направлен на поиск чувствительных персональных данных. Ищите законно доступные публичные публикации."
    else:
        try:
            detected_kind, detected_label, results = collect_results(query)
        except Exception:
            error = "Поисковый провайдер временно недоступен. Попробуйте позже."
    return templates.TemplateResponse(request=request, name="index.html", context={
        "request": request, "results": results, "query": query, "error": error,
        "detected_label": detected_label, "detected_kind": detected_kind
    })


@app.get("/report")
def report(query: str):
    query = query.strip()
    if not query or len(query) > MAX_QUERY_LENGTH or not is_safe_query(query):
        return HTMLResponse("Некорректный или недопустимый запрос.", status_code=400)
    try:
        kind, label, results = collect_results(query)
    except Exception:
        return HTMLResponse("Поисковый провайдер временно недоступен. Не удалось сформировать отчёт.", status_code=503)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm, topMargin=16*mm, bottomMargin=16*mm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallBody", parent=styles["BodyText"], fontSize=8, leading=11, spaceAfter=5))
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontSize=18, leading=22, alignment=TA_LEFT))
    story = [
        Paragraph("OSINT HUNTER — PUBLIC SOURCES REPORT", styles["ReportTitle"]),
        Spacer(1, 5*mm),
        Paragraph(f"<b>Query:</b> {escape(unidecode(query))}", styles["BodyText"]),
        Paragraph(f"<b>Auto-detected:</b> {escape(unidecode(label))}", styles["BodyText"]),
        Paragraph(f"<b>Сформировано (UTC):</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}", styles["BodyText"]),
        Paragraph(f"<b>Найдено источников:</b> {len(results)}", styles["BodyText"]),
        Spacer(1, 5*mm),
    ]
    if not results:
        story.append(Paragraph("No public search results were returned. This does not prove that no information exists.", styles["BodyText"]))
    for index, item in enumerate(results, 1):
        title = unidecode(item["title"])
        snippet = unidecode(item["snippet"])
        url = escape(item["url"])
        story.extend([
            Paragraph(f"<b>{index}. {escape(title)}</b>", styles["BodyText"]),
            Paragraph(escape(snippet), styles["SmallBody"]),
            Paragraph(f"Source: {url}", styles["SmallBody"]),
            Spacer(1, 2*mm),
        ])
    story.extend([
        Spacer(1, 5*mm),
        Paragraph("<b>Limitations:</b> This report contains only links and snippets returned by public-source search. A matching name, username, email, or phone number does not verify identity, contact ownership, or factual accuracy. Check primary sources and context. Do not use this report for harassment, doxxing, or discrimination.", styles["SmallBody"]),
        Paragraph("Note: Russian text is transliterated in this PDF for font compatibility.", styles["SmallBody"]),
    ])
    doc.build(story)
    buffer.seek(0)
    filename = "osint-hunter-report.pdf"
    return StreamingResponse(buffer, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{filename}"'
    })


@app.get("/health")
def health():
    return {"status": "ok", "service": "osint-hunter-web", "version": "1.4.0"}
