from app.models import DetectionItem

TYPE_MASK_STRATEGIES = {
    "api_key": "partial",
    "password": "full",
    "id_card": "partial_keep_ends",
    "phone_number": "partial_keep_ends",
    "email": "partial_email",
    "credit_card": "partial_keep_ends",
    "private_key": "full",
    "token": "full",
    "ip_address": "partial",
    "connection_string": "mask_credentials",
    "person_name": "partial_keep_first",
    "organization": "partial_keep_first",
    "location": "partial_keep_first",
    "financial": "full",
    "date": "keep",
}


def desensitize(text: str, detections: list[DetectionItem]) -> str:
    sorted_detections = sorted(detections, key=lambda d: d.start, reverse=True)
    result = text
    for det in sorted_detections:
        strategy = TYPE_MASK_STRATEGIES.get(det.type, "full")
        masked = _apply_strategy(det.value, strategy)
        result = result[:det.start] + masked + result[det.end:]
    return result


def _apply_strategy(value: str, strategy: str) -> str:
    if strategy == "full":
        return "*" * len(value)
    if strategy == "partial":
        if len(value) <= 4:
            return "*" * len(value)
        return value[:2] + "*" * (len(value) - 4) + value[-2:]
    if strategy == "partial_keep_ends":
        if len(value) <= 4:
            return "*" * len(value)
        return value[:2] + "*" * (len(value) - 4) + value[-2:]
    if strategy == "partial_email":
        at_idx = value.find("@")
        if at_idx <= 1:
            return "*" * len(value)
        local = value[:at_idx]
        domain = value[at_idx:]
        return local[0] + "***" + domain
    if strategy == "partial_keep_first":
        if len(value) <= 1:
            return "*"
        return value[0] + "*" * (len(value) - 1)
    if strategy == "mask_credentials":
        return redden_connection_string(value)
    if strategy == "keep":
        return value
    return "*" * len(value)


def redden_connection_string(value: str) -> str:
    if "://" not in value:
        return "*" * len(value)
    proto, rest = value.split("://", 1)
    at_idx = rest.find("@")
    if at_idx == -1:
        return proto + "://" + "*" * len(rest)
    credentials = rest[:at_idx]
    host_part = rest[at_idx:]
    if ":" in credentials:
        user, _ = credentials.split(":", 1)
        return proto + "://" + user + ":****" + host_part
    return proto + "://" + "****" + host_part
