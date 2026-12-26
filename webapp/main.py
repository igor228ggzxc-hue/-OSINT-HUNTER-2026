import io
import re
import logging
from concurrent.futures import ThreadPoolExecutor, wait, as_completed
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

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
MAX_QUERY_LENGTH = 180
MAX_RESULTS = 12
SEARCH_QUERY_TIMEOUT = 6
SEARCH_TOTAL_TIMEOUT = 9
SEARCH_WORKERS = 8
SOCIAL_SITES = ["instagram.com", "tiktok.com", "x.com", "youtube.com", "reddit.com", "github.com", "t.me", "facebook.com"]
app = FastAPI(title="OSINT Hunter Web", version="1.6.2")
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


def _is_social_profile_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    return any(host == site or host.endswith("." + site) for site in SOCIAL_SITES)


def _matches_query(query: str, item: dict, kind: str) -> bool:
    haystack = " ".join([
        str(item.get("title") or ""),
        str(item.get("body") or ""),
        str(item.get("href") or ""),
    ]).casefold()
    if kind == "email":
        return query.casefold() in haystack
    if kind == "phone":
        digits = re.sub(r"\D", "", query)
        found_digits = re.sub(r"\D", "", haystack)
        return len(digits) >= 7 and digits in found_digits
    if kind == "domain":
        host = (urlparse(query if "://" in query else "https://" + query).hostname or query).casefold()
        return host in haystack
    tokens = [t.casefold() for t in re.findall(r"[\w@.-]+", query) if len(t) > 1]
    return bool(tokens) and all(token in haystack for token in tokens)


def _run_platform_search(search_query: str, kind: str) -> tuple[str, list]:
    """Run one bounded public search in an isolated client."""
    region = "ru-ru" if kind == "phone" else "wt-wt"
    # Bing is tried first because the current Render runtime repeatedly times
    # out against DuckDuckGo's HTML endpoint. Each worker has its own client.
    with DDGS(timeout=SEARCH_QUERY_TIMEOUT) as ddgs:
        # Avoid DuckDuckGo: Render logs showed repeated timeouts against
        # html.duckduckgo.com. Use ordered independent provider fallbacks.
        items = ddgs.text(
            search_query,
            max_results=8,
            backend="bing,brave,google,yahoo",
            region=region,
        )
        try:
            found = list(items or [])
        except Exception as exc:
            # DDGS raises "No results found" for a valid empty search.
            # Treat that as an empty result set, not as provider downtime.
            if "no results found" in str(exc).casefold():
                logger.info("Search provider returned zero candidates for a platform query")
                return search_query, []
            raise
        logger.info("Search provider returned %s candidates for a platform query", len(found))
        return search_query, found


def collect_results(query: str, mode: str = "auto") -> tuple[str, str, list]:
    kind, label, detected_query = detect_input(query)
    if mode == "social":
        kind, label = "username", "Публичный никнейм"

    if kind == "domain":
        host = urlparse(query if "://" in query else "https://" + query).hostname or query
        search_term = f'"{host}"'
    elif kind == "phone":
        # Normalize correctly: remove every non-digit character.
        digits = re.sub(r"\D", "", query)
        search_term = f'"{query}" OR "{digits}"'
    else:
        search_term = detected_query

    search_queries = [f"site:{site} {search_term}" for site in SOCIAL_SITES]
    results, seen = [], set()
    successful_queries = 0
    failed_queries = 0
    executor = ThreadPoolExecutor(max_workers=SEARCH_WORKERS, thread_name_prefix="osint-search")
    futures = {
        executor.submit(_run_platform_search, search_query, kind): search_query
        for search_query in search_queries
    }
    try:
        done, pending = wait(futures, timeout=SEARCH_TOTAL_TIMEOUT)
        for future in pending:
            future.cancel()
        for future in done:
            try:
                _, items = future.result()
                successful_queries += 1
            except Exception as exc:
                failed_queries += 1
                logger.warning("Search provider failed: %r", exc)
                continue

            for item in items:
                url = str(item.get("href") or "").strip()
                parsed = urlparse(url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    continue
                if not _is_social_profile_url(url) or url in seen:
                    continue
                match_query = query.lstrip("@") if kind == "username" else query
                if not _matches_query(match_query, item, kind):
                    continue
                seen.add(url)
                results.append({
                    "title": str(item.get("title") or "Публичная страница")[:180],
                    "url": url,
                    "snippet": str(item.get("body") or "")[:700],
                    "domain": parsed.hostname,
                    "source_type": "Публичная страница соцсети",
                    "match_note": "Совпадение найдено в открытом заголовке, описании или URL; принадлежность человеку не подтверждена.",
                })
                if len(results) >= MAX_RESULTS:
                    break
            if len(results) >= MAX_RESULTS:
                break
        timed_out = len(pending)
        if successful_queries == 0:
            raise RuntimeError(
                f"Search provider unavailable: failed={failed_queries}, timed_out={timed_out}"
            )
        if timed_out:
            logger.warning("Search deadline reached; %s platform queries did not finish", timed_out)
    finally:
        # Do not keep the user's HTTP request waiting for slow provider threads.
        executor.shutdown(wait=False, cancel_futures=True)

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
            logger.exception("Public search request failed")
            error = "Сейчас поисковые службы не ответили. Попробуйте ещё раз через минуту."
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
        logger.exception("PDF report search failed")
        return HTMLResponse("Сейчас поисковые службы не ответили. Не удалось сформировать отчёт.", status_code=503)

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
        Paragraph("<b>Limitations:</b> This report contains only candidate public pages on selected social platforms. A text match does not verify identity, account ownership, contact ownership, or factual accuracy. Check each profile directly and use only with appropriate consent. Do not use this report for harassment, doxxing, or discrimination.", styles["SmallBody"]),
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
    return {"status": "ok", "service": "osint-hunter-web", "version": "1.6.1"}
