VALID_LEVELS = {"High", "Medium", "Low"}


def validate_alert(module, threat_level, message):
    errors = []
    module = (module or "").strip()
    threat_level = (threat_level or "").strip().title()
    message = (message or "").strip()

    if not module:
        errors.append("Module is required.")
    if threat_level not in VALID_LEVELS:
        errors.append("Threat level must be High, Medium, or Low.")
    if not message:
        errors.append("Alert message is required.")
    if len(message) > 500:
        errors.append("Alert message must be 500 characters or fewer.")

    if errors:
        return None, errors

    return {
        "module": module,
        "threat_level": threat_level,
        "message": message,
    }, []


def severity_badge_class(severity):
    severity = (severity or "").lower()
    if severity == "high":
        return "badge-high"
    if severity == "medium":
        return "badge-medium"
    return "badge-low"
