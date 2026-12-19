
def calculate_confidence(
    failure_classification: str,
    relationship: str,
    failure: dict,
    test_matched: bool = True,
) -> dict:
    """Calculate evidence-based confidence for a regression candidate."""

    score = 0
    evidence = []

    if failure_classification == "new_failure":
        score += 50
        evidence.append("Test passed on baseline and failed after change.")

    elif failure_classification == "pre_existing_failure":
        evidence.append("Failure already existed in the baseline.")

    else:
        evidence.append("Baseline evidence is insufficient.")

    if relationship == "direct":
        score += 30
        evidence.append("Direct dependency path found.")

    elif relationship == "indirect":
        score += 15
        evidence.append("Indirect dependency path found.")

    if (
        failure.get("expected") is not None
        and failure.get("actual") is not None
    ):
        score += 10
        evidence.append("Expected and actual values were extracted.")

    if test_matched:
        score += 10
        evidence.append("Failure matched a discovered test.")

    if score >= 80:
        level = "high"
    elif score >= 50:
        level = "medium"
    else:
        level = "low"

    return {
        "confidence_score": min(score, 100),
        "confidence_level": level,
        "confidence_evidence": evidence,
    }
