"""Live metrics computed from production data (dashboard + docs). Returns None where data is not yet available."""

from .config import settings
from .db import conn


def live_metrics() -> dict:
    thr = settings().alert_threshold
    with conn() as c:
        tput = c.execute(
            """SELECT count(*) FILTER (WHERE s.scored_at > now() - interval '1 hour') AS last_hour,
                      count(*) FILTER (WHERE s.scored_at > now() - interval '24 hours') AS last_24h,
                      count(*) AS total,
                      percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM s.scored_at - r.discovered_at)) AS lat_p50,
                      percentile_cont(0.9) WITHIN GROUP (ORDER BY extract(epoch FROM s.scored_at - r.discovered_at)) AS lat_p90,
                      percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM r.discovered_at - r.published_at))
                        FILTER (WHERE r.published_at IS NOT NULL) AS discover_p50
               FROM scores s JOIN releases r ON r.id = s.release_id"""
        ).fetchone()
        span = c.execute(
            "SELECT extract(epoch FROM max(scored_at) - min(scored_at)) / 3600 AS h FROM scores"
        ).fetchone()
        prec = c.execute(
            """SELECT count(*) FILTER (WHERE l.label = 'malicious') AS tp, count(*) AS reviewed
               FROM labels l JOIN scores s ON s.release_id = l.release_id WHERE s.score >= %s""",
            (thr,),
        ).fetchone()
        # time to detection vs OSV publication, for OSV MAL records published after we started ingesting
        ttd = c.execute(
            """WITH start AS (SELECT min(discovered_at) AS t FROM releases),
                    matched AS (
                      SELECT o.id, o.published_at, min(s.scored_at) FILTER (WHERE s.score >= %s) AS flagged_at,
                             bool_or(r.id IS NOT NULL) AS ingested
                      FROM osv_mal o CROSS JOIN start
                      LEFT JOIN releases r ON r.ecosystem = o.ecosystem AND lower(r.name) = lower(o.name)
                                           AND (r.version = ANY(o.versions) OR cardinality(o.versions) = 0)
                      LEFT JOIN scores s ON s.release_id = r.id
                      WHERE o.published_at > start.t
                      GROUP BY o.id, o.published_at)
               SELECT count(*) AS osv_new, count(*) FILTER (WHERE ingested) AS ingested, count(flagged_at) AS flagged,
                      percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM published_at - flagged_at)) AS lead_p50,
                      percentile_cont(0.9) WITHIN GROUP (ORDER BY extract(epoch FROM published_at - flagged_at)) AS lead_p90
               FROM matched""",
            (thr,),
        ).fetchone()
    hours = float(span["h"] or 0)
    return {
        "releases_scored_total": tput["total"],
        "releases_scored_last_hour": tput["last_hour"],
        "releases_scored_last_24h": tput["last_24h"],
        "releases_scored_per_hour_avg": round(tput["total"] / hours, 1) if hours > 0.25 else None,
        "ingest_to_score_seconds_p50": _r(tput["lat_p50"]),
        "ingest_to_score_seconds_p90": _r(tput["lat_p90"]),
        "publish_to_discovery_seconds_p50": _r(tput["discover_p50"]),
        "alert_precision": round(prec["tp"] / prec["reviewed"], 3) if prec["reviewed"] else None,
        "alerts_reviewed": prec["reviewed"],
        "osv_mal_since_start": ttd["osv_new"],
        "osv_coverage_ingested": round(ttd["ingested"] / ttd["osv_new"], 3) if ttd["osv_new"] else None,
        "osv_coverage_flagged": round(ttd["flagged"] / ttd["osv_new"], 3) if ttd["osv_new"] else None,
        # positive = we flagged it before OSV published it
        "detection_lead_vs_osv_hours_p50": _r(ttd["lead_p50"], 3600),
        "detection_lead_vs_osv_hours_p90": _r(ttd["lead_p90"], 3600),
    }


def _r(v, div: float = 1) -> float | None:
    return None if v is None else round(float(v) / div, 2)
