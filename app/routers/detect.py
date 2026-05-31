import time
import logging

from fastapi import APIRouter, HTTPException

from app.models import DetectionRequest, DetectionResponse, DetectionItem
from app.engines.rule_engine import rule_based_detect
from app.engines.ner_engine import ner_detect
from app.processors.desensitizer import desensitize
from app.generators.suggestion import generate_suggestions

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["detection"])


def _merge_detections(
    rule_results: list[DetectionItem], ner_results: list[DetectionItem]
) -> list[DetectionItem]:
    all_items = rule_results + ner_results
    all_items.sort(key=lambda d: d.start)
    if not all_items:
        return []
    merged = [all_items[0]]
    for item in all_items[1:]:
        last = merged[-1]
        if item.start >= last.end:
            merged.append(item)
        elif item.confidence > last.confidence:
            merged[-1] = item
    return merged


@router.post("/detect", response_model=DetectionResponse)
def detect_sensitive_info(request: DetectionRequest):
    if not request.text or not request.text.strip():
        raise HTTPException(status_code=400, detail="Input text cannot be empty")

    t_total = time.monotonic()

    t0 = time.monotonic()
    rule_results = rule_based_detect(request.text)
    t_rule = time.monotonic() - t0

    t0 = time.monotonic()
    ner_results = ner_detect(request.text)
    t_ner = time.monotonic() - t0

    detections = _merge_detections(rule_results, ner_results)

    desensitized = desensitize(request.text, detections)

    suggestions = generate_suggestions(detections)

    t_total_elapsed = time.monotonic() - t_total
    if t_total_elapsed > 1.0:
        logger.warning(
            "Slow request: total=%.3fs rule=%.3fs ner=%.3fs text_len=%d",
            t_total_elapsed,
            t_rule,
            t_ner,
            len(request.text),
        )

    return DetectionResponse(
        detections=detections,
        desensitized_text=desensitized,
        suggestions=suggestions,
    )


@router.get("/health")
def health_check():
    return {"status": "ok", "service": "sensitive-info-detector"}
