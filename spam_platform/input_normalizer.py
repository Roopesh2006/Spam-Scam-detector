import re
import html
import time


def normalize_message(raw_text, platform="sms", sender=None, timestamp=None):
    if not isinstance(raw_text, str):
        raw_text = str(raw_text) if raw_text is not None else ""

    cleaned = html.unescape(raw_text)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    urls = re.findall(r"https?://\S+|www\.\S+", cleaned)
    phones = re.findall(
        r"\+?\d{1,4}?[-.\s]?\(?\d{1,3}?\)?[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,9}",
        cleaned
    )
    emails = re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", cleaned)

    return {
        "text": cleaned,
        "platform": platform.lower().strip(),
        "sender": sender or "unknown",
        "timestamp": timestamp or time.time(),
        "extracted_urls": urls,
        "extracted_phones": phones,
        "extracted_emails": emails,
        "raw_length": len(raw_text),
        "cleaned_length": len(cleaned)
    }
