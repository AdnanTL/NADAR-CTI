#!/usr/bin/env python3
"""NADAR — Risk Scoring Engine"""

CATEGORY_WEIGHTS = {
    "ransomware_mention":       50,
    "credential_exposure":      45,
    "github_leak":              40,
    "public_service_exposure":  35,
    "infrastructure_leak":      30,
    "paste_mention":            25,
    "urlscan_exposure":         20,
    "certificate_transparency":  5,
}

SENSITIVE_KEYWORDS = [
    "admin","vpn","mail","smtp","ftp","ssh","rdp","backup",
    "db","database","api","dev","staging","prod",
    "password","passwd","secret","token","key","credentials",
]

SEVERITY_COLOR = {
    "CRITICAL": "bold red",
    "HIGH":     "bold yellow",
    "MEDIUM":   "bold cyan",
    "LOW":      "bold green",
}

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}


def score_finding(category: str, confidence: int, asset: str, description: str = "") -> str:
    score = confidence
    score += CATEGORY_WEIGHTS.get(category, 10)
    asset_lower = asset.lower()
    desc_lower = description.lower()
    for kw in SENSITIVE_KEYWORDS:
        if kw in asset_lower or kw in desc_lower:
            score += 8
            break
    if score >= 90: return "CRITICAL"
    if score >= 65: return "HIGH"
    if score >= 40: return "MEDIUM"
    return "LOW"

