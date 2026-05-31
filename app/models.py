from pydantic import BaseModel
from typing import Optional


class DetectionRequest(BaseModel):
    text: str
    language: Optional[str] = "auto"


class DetectionItem(BaseModel):
    type: str
    value: str
    start: int
    end: int
    confidence: float
    source: str


class DetectionResponse(BaseModel):
    detections: list[DetectionItem]
    desensitized_text: str
    suggestions: list[str]
