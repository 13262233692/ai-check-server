import logging
import time
from typing import Optional

import spacy
from app.models import DetectionItem

logger = logging.getLogger(__name__)

_nlp: Optional[spacy.language.Language] = None

SPACY_TO_SENSITIVE_TYPE = {
    "PERSON": "person_name",
    "ORG": "organization",
    "GPE": "location",
    "LOC": "location",
    "MONEY": "financial",
    "DATE": "date",
}

NER_CONFIDENCE_MAP = {
    "PERSON": 0.85,
    "ORG": 0.70,
    "GPE": 0.65,
    "LOC": 0.65,
    "MONEY": 0.80,
    "DATE": 0.50,
}


def _load_model() -> spacy.language.Language:
    global _nlp
    if _nlp is not None:
        return _nlp
    try:
        _nlp = spacy.load("en_core_web_sm")
        logger.info("spaCy model en_core_web_sm loaded successfully")
    except OSError:
        logger.warning("spaCy model not found, downloading en_core_web_sm...")
        from spacy.cli import download as spacy_download
        spacy_download("en_core_web_sm")
        _nlp = spacy.load("en_core_web_sm")
    return _nlp


def ner_detect(text: str) -> list[DetectionItem]:
    nlp = _load_model()
    t0 = time.monotonic()
    doc = nlp(text)
    elapsed = time.monotonic() - t0
    if elapsed > 1.0:
        logger.warning(
            "Slow NER processing: %.3fs on text (len=%d)", elapsed, len(text)
        )
    results: list[DetectionItem] = []
    for ent in doc.ents:
        sensitive_type = SPACY_TO_SENSITIVE_TYPE.get(ent.label_)
        if sensitive_type is None:
            continue
        confidence = NER_CONFIDENCE_MAP.get(ent.label_, 0.50)
        results.append(
            DetectionItem(
                type=sensitive_type,
                value=ent.text,
                start=ent.start_char,
                end=ent.end_char,
                confidence=confidence,
                source=f"ner:{ent.label_}",
            )
        )
    results.sort(key=lambda d: d.start)
    return results
