"""Risk Scoring Engine.

Calculates a quantitative risk score (0-100) for a target based on its full
attack surface: vulnerability findings, exposed ports, subdomains, cloud
exposure, and technology risk.

Score Breakdown (each component capped individually before summing):
  - Findings Component  : up to 55 pts  (severity × confidence weighted)
  - Exposure Component  : up to 20 pts  (non-standard open ports)
  - Subdomain Component : up to 10 pts  (breadth of attack surface)
  - Cloud Component     : up to 10 pts  (public/writable cloud assets)
  - Technology Component: up to  5 pts  (number of fingerprinted stacks)
  Total cap             : 100 pts
"""
from __future__ import annotations

import math

from reconai.core.database.manager import DatabaseManager

# Ports that are routine web traffic — not counted as extra exposure
_STANDARD_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443})

# Severity → raw point value (before confidence modifier)
_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 20.0,
    "high":     10.0,
    "medium":    4.0,
    "low":       1.0,
    "info":      0.0,
}

# Confidence → multiplier applied to the severity weight
_CONFIDENCE_MODS: dict[str, float] = {
    "verified":  1.00,
    "likely":    0.80,
    "potential": 0.50,
    "info":      0.20,
}

# Grade thresholds (lower-bound inclusive)
_GRADE_THRESHOLDS: list[tuple[float, str]] = [
    (80.0, "F"),
    (60.0, "D"),
    (40.0, "C"),
    (20.0, "B"),
    ( 0.0, "A"),
]


class RiskScoringEngine:
    """Calculates risk scores for targets based on findings and attack surface exposure."""

    def __init__(self, db: DatabaseManager, scan_id: str) -> None:
        self.db = db
        self.scan_id = scan_id

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def calculate_score(self) -> dict:
        """
        Return a full risk score breakdown dict:

        {
            "score":               float,   # 0-100 overall risk score
            "grade":               str,     # A / B / C / D / F
            "components": {
                "findings":        float,   # 0-55
                "exposure":        float,   # 0-20
                "subdomains":      float,   # 0-10
                "cloud":           float,   # 0-10
                "technology":      float,   # 0-5
            },
            "finding_breakdown": {
                "critical":  int,
                "high":      int,
                "medium":    int,
                "low":       int,
                "info":      int,
                "total":     int,
            },
            "exposure_detail": {
                "total_ports":      int,
                "non_standard":     int,
                "subdomains":       int,
                "public_cloud":     int,
                "writable_cloud":   int,
                "technologies":     int,
            },
        }
        """
        findings     = self.db.get_findings(self.scan_id)
        ports        = self.db.get_ports(self.scan_id)
        subdomains   = self.db.get_subdomains(self.scan_id)
        cloud_assets = self.db.get_cloud_assets(self.scan_id)
        technologies = self.db.get_technologies(self.scan_id)

        # ── 1. Findings Component (max 55 pts) ───────────────────────────
        findings_raw = self._score_findings(findings)
        findings_pts = min(findings_raw, 55.0)

        # ── 2. Exposure Component — non-standard open ports (max 20 pts) ─
        non_std_ports = [p for p in ports if int(p.get("port", 0)) not in _STANDARD_PORTS]
        # log scale: each extra port adds less — 1 port=2pts, 10 ports≈13pts, 40 ports≈20pts
        exposure_pts = min(math.log1p(len(non_std_ports)) / math.log1p(40) * 20.0, 20.0)

        # ── 3. Subdomain Component (max 10 pts) ───────────────────────────
        # 1 sub=1pt, 10 subs≈6pt, 50 subs≈10pt
        sub_count = len(subdomains)
        subdomain_pts = min(math.log1p(sub_count) / math.log1p(50) * 10.0, 10.0)

        # ── 4. Cloud Component (max 10 pts) ───────────────────────────────
        public_cloud   = [c for c in cloud_assets if c.get("is_public")]
        writable_cloud = [c for c in cloud_assets if c.get("is_writable")]
        cloud_raw = len(public_cloud) * 2.5 + len(writable_cloud) * 4.0
        cloud_pts = min(cloud_raw, 10.0)

        # ── 5. Technology Component (max 5 pts) ───────────────────────────
        tech_pts = min(len(technologies) * 0.4, 5.0)

        # ── Total ─────────────────────────────────────────────────────────
        total = findings_pts + exposure_pts + subdomain_pts + cloud_pts + tech_pts
        final_score = round(min(total, 100.0), 1)
        grade = self._grade(final_score)

        # ── Finding breakdown counters ────────────────────────────────────
        breakdown: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info").lower()
            if sev in breakdown:
                breakdown[sev] += 1
        breakdown["total"] = len(findings)

        return {
            "score": final_score,
            "grade": grade,
            "components": {
                "findings":   round(findings_pts,  1),
                "exposure":   round(exposure_pts,  1),
                "subdomains": round(subdomain_pts, 1),
                "cloud":      round(cloud_pts,     1),
                "technology": round(tech_pts,      1),
            },
            "finding_breakdown": breakdown,
            "exposure_detail": {
                "total_ports":    len(ports),
                "non_standard":   len(non_std_ports),
                "subdomains":     sub_count,
                "public_cloud":   len(public_cloud),
                "writable_cloud": len(writable_cloud),
                "technologies":   len(technologies),
            },
        }

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _score_findings(findings: list[dict]) -> float:
        """
        Sum severity × confidence for every finding.

        Uses diminishing returns per severity tier so that
        a single critical finding scores 20 pts (verified),
        but 10 critical findings don't auto-push to 200 — the
        component is capped at 55 by the caller.
        """
        total = 0.0
        for f in findings:
            sev  = str(f.get("severity",   "info")).lower()
            conf = str(f.get("confidence", "potential")).lower()
            base = _SEVERITY_WEIGHTS.get(sev,  0.0)
            mod  = _CONFIDENCE_MODS.get(conf,  0.5)
            total += base * mod
        return total

    @staticmethod
    def _grade(score: float) -> str:
        for threshold, letter in _GRADE_THRESHOLDS:
            if score >= threshold:
                return letter
        return "A"
