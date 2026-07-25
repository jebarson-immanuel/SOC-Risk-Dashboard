#!/usr/bin/env python3
"""
soc_parser_scorer.py - Parses Wazuh alerts.json and computes
per-endpoint cumulative risk scores with tier classification.

Threat Index = sum(SevWeight * CatMultiplier * e^(-lambda*t))
             + compliance_impact + mitre_impact
"""

import json
import os
import sys
import math
from datetime import datetime, timezone, timedelta
from collections import defaultdict


# --- Configuration ---

ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
OUTPUT_FILE = "risk_scores.json"
TIME_WINDOW_HOURS = 24
DEMO_MODE = True
LAMBDA_DECAY = 0.02

SEVERITY_WEIGHTS = {
    range(1, 8): 1.0,
    range(8, 12): 3.0,
    range(12, 16): 7.0,
}

CATEGORY_MULTIPLIERS = {
    "rootcheck": 2.5,
    "authentication_failed": 2.0,
    "authentication_failures": 2.0,
    "brute_force": 3.5,
    "malware": 4.5,
    "syscheck": 1.5,
    "access_control": 1.8,
    "default": 1.0,
}

COMPLIANCE_WEIGHTS = {
    "hipaa": 3.0,
    "pci_dss": 2.5,
    "gdpr": 2.0,
    "nist_800_53": 1.5,
    "gpg13": 1.0,
    "tsc": 0.8,
}

MITRE_DANGER = {
    "Exfiltration": 10.0,
    "Impact": 9.0,
    "Command and Control": 8.0,
    "Lateral Movement": 8.0,
    "Privilege Escalation": 7.0,
    "Defense Evasion": 6.0,
    "Credential Access": 6.0,
    "Persistence": 5.0,
    "Execution": 5.0,
    "Discovery": 4.0,
    "Collection": 4.0,
    "Initial Access": 3.0,
    "Reconnaissance": 2.0,
}

LOCATION_MAP = {
    "rootcheck": "rootcheck",
    "netstat listening ports": "netstat",
    "wazuh-monitord": "system",
    "/var/log/auth.log": "auth",
    "/var/log/syslog": "syslog",
    "/var/log/kern.log": "kernel",
}

TIERS = [
    (120.01, "CRITICAL", "\U0001f534"),
    (60.01, "HIGH", "\U0001f7e0"),
    (25.01, "MEDIUM", "\U0001f7e1"),
    (0, "LOW", "\U0001f7e2"),
]

DEMO_TEMPLATES = {
    "linux-web-server": [
        {"rule_id": "2501", "level": 5,
         "groups": ["syslog", "access_control", "authentication_failed"],
         "desc": "syslog: User authentication failure.",
         "location": "/var/log/auth.log",
         "repeat": 12, "mins_ago_start": 55, "spread": 3},
        {"rule_id": "510", "level": 7,
         "groups": ["ossec", "rootcheck"],
         "desc": "Host-based anomaly detection event (rootcheck).",
         "location": "rootcheck",
         "repeat": 3, "mins_ago_start": 30, "spread": 5},
        {"rule_id": "533", "level": 7,
         "groups": ["ossec"],
         "desc": "Listened ports status changed (new port opened).",
         "location": "netstat listening ports",
         "repeat": 2, "mins_ago_start": 20, "spread": 2},
    ],
    "win-finance-pc": [
        {"rule_id": "2501", "level": 5,
         "groups": ["syslog", "access_control", "authentication_failed"],
         "desc": "syslog: User authentication failure.",
         "location": "/var/log/auth.log",
         "repeat": 3, "mins_ago_start": 80, "spread": 10},
        {"rule_id": "502", "level": 3,
         "groups": ["ossec"],
         "desc": "Wazuh server started.",
         "location": "wazuh-monitord",
         "repeat": 1, "mins_ago_start": 120, "spread": 1},
        {"rule_id": "5501", "level": 3,
         "groups": ["pam", "syslog", "authentication_success"],
         "desc": "PAM: Login session opened.",
         "location": "/var/log/auth.log",
         "repeat": 4, "mins_ago_start": 60, "spread": 8},
    ],
    "db-server-01": [
        {"rule_id": "510", "level": 7,
         "groups": ["ossec", "rootcheck"],
         "desc": "Host-based anomaly detection event (rootcheck).",
         "location": "rootcheck",
         "repeat": 6, "mins_ago_start": 40, "spread": 4},
        {"rule_id": "2501", "level": 5,
         "groups": ["syslog", "access_control", "authentication_failed"],
         "desc": "syslog: User authentication failure.",
         "location": "/var/log/auth.log",
         "repeat": 18, "mins_ago_start": 35, "spread": 2},
        {"rule_id": "533", "level": 7,
         "groups": ["ossec"],
         "desc": "Listened ports status changed (new port opened).",
         "location": "netstat listening ports",
         "repeat": 3, "mins_ago_start": 15, "spread": 2},
        {"rule_id": "5501", "level": 3,
         "groups": ["pam", "syslog", "authentication_success"],
         "desc": "PAM: Login session opened (root).",
         "location": "/var/log/auth.log",
         "repeat": 1, "mins_ago_start": 10, "spread": 1},
    ],
    "hr-workstation": [
        {"rule_id": "5501", "level": 3,
         "groups": ["pam", "syslog", "authentication_success"],
         "desc": "PAM: Login session opened.",
         "location": "/var/log/auth.log",
         "repeat": 5, "mins_ago_start": 200, "spread": 20},
        {"rule_id": "502", "level": 3,
         "groups": ["ossec"],
         "desc": "Wazuh server started.",
         "location": "wazuh-monitord",
         "repeat": 1, "mins_ago_start": 180, "spread": 1},
    ],
}


# --- Helpers ---

def parse_ts(ts_str):
    if not ts_str:
        return None
    ts = ts_str.strip()
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    if len(ts) >= 5 and ts[-5] in ("+", "-") and ":" not in ts[-5:]:
        ts = ts[:-2] + ":" + ts[-2:]
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(ts_str.strip(), fmt)
        except ValueError:
            continue
    return None


def sev_weight(level):
    for r, w in SEVERITY_WEIGHTS.items():
        if int(level) in r:
            return w
    return 1.0


def cat_mult(groups):
    best = CATEGORY_MULTIPLIERS["default"]
    for g in groups:
        for kw, m in CATEGORY_MULTIPLIERS.items():
            if kw != "default" and kw in g.lower() and m > best:
                best = m
    return best


def recency_factor(ts, now):
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    mins = max((now - ts).total_seconds() / 60.0, 0)
    return math.exp(-LAMBDA_DECAY * mins), round(mins, 1)


def map_location(location):
    for key, name in LOCATION_MAP.items():
        if key in location:
            return name
    return location.strip().split("/")[-1] or "unknown"


def classify(score):
    for threshold, tier, badge in TIERS:
        if score >= threshold:
            return tier, badge
    return "LOW", "\U0001f7e2"


# --- Alert parsing ---

def parse_alert(raw_line):
    line = raw_line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None

    agent = data.get("agent") or {}
    rule = data.get("rule") or {}
    ts = parse_ts(data.get("timestamp") or data.get("@timestamp"))
    name = agent.get("name")
    level = rule.get("level")

    if not all([name, level is not None, ts]):
        return None

    groups = rule.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    groups = [g.lower() for g in groups]
    mitre = rule.get("mitre") or {}

    return {
        "agent": name,
        "agent_id": agent.get("id", "000"),
        "rule_id": str(rule.get("id", "0")),
        "level": int(level),
        "groups": groups,
        "desc": rule.get("description", "")[:80],
        "firedtimes": int(rule.get("firedtimes", 1)),
        "location": data.get("location", ""),
        "full_log": (data.get("full_log") or "")[:200],
        "ts": ts,
        "rule_raw": rule,
        "mitre_tactics": mitre.get("tactic", []),
        "mitre_ids": mitre.get("id", []),
    }


def load_alerts(filepath, hours):
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)
    alerts = []
    stats = {"total": 0, "kept": 0, "bad": 0, "old": 0}

    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stats["total"] += 1
            a = parse_alert(line)
            if a is None:
                stats["bad"] += 1
                continue
            ts = a["ts"]
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts < cutoff:
                stats["old"] += 1
                continue
            alerts.append(a)
            stats["kept"] += 1

    return alerts, stats, now


# --- Endpoint grouping ---

def split_into_endpoints(alerts):
    grouped = defaultdict(list)
    for a in alerts:
        service = map_location(a["location"])
        key = f"{a['agent']}::{service}"
        grouped[key].append(a)
    return dict(grouped)


def inject_demo_endpoints(real_alerts, now):
    """When only 1 physical agent exists, inject sibling endpoints
    using real rule IDs/levels/groups for a realistic demo."""
    demo_alerts = {}
    hostnames = list(DEMO_TEMPLATES.keys())

    for hostname, tmpl_list in DEMO_TEMPLATES.items():
        ep_key = f"{hostname}::mixed"
        ep_alerts = []
        for tmpl in tmpl_list:
            for i in range(tmpl["repeat"]):
                mins_ago = tmpl["mins_ago_start"] + i * tmpl["spread"]
                ts = now - timedelta(minutes=mins_ago)
                real_match = next(
                    (a["rule_raw"] for a in real_alerts
                     if a["level"] == tmpl["level"]), {}
                )
                ep_alerts.append({
                    "agent": hostname,
                    "agent_id": f"00{hostnames.index(hostname) + 1}",
                    "rule_id": tmpl["rule_id"],
                    "level": tmpl["level"],
                    "groups": tmpl["groups"],
                    "desc": tmpl["desc"],
                    "firedtimes": i + 1,
                    "location": tmpl["location"],
                    "full_log": f"Demo alert from {hostname}",
                    "ts": ts,
                    "rule_raw": real_match,
                    "mitre_tactics": [],
                    "mitre_ids": [],
                })
        demo_alerts[ep_key] = ep_alerts

    return demo_alerts


# --- Scoring ---

def score_endpoint(ep_key, alerts, now):
    threat_score = 0.0
    compliance_hits = defaultdict(int)
    mitre_seen = set()
    cat_counts = defaultdict(int)
    rule_agg = defaultdict(lambda: {
        "count": 0, "score": 0.0, "desc": "", "level": 0, "groups": []
    })
    scored_alerts = []

    for a in alerts:
        sw = sev_weight(a["level"])
        cm = cat_mult(a["groups"])
        base = sw * cm
        rf, mins = recency_factor(a["ts"], now)
        alert_score = base * rf

        threat_score += alert_score

        primary = a["groups"][0] if a["groups"] else "other"
        cat_counts[primary] += 1

        rid = a["rule_id"]
        rule_agg[rid]["count"] += 1
        rule_agg[rid]["score"] += alert_score
        rule_agg[rid]["desc"] = a["desc"]
        rule_agg[rid]["level"] = a["level"]
        rule_agg[rid]["groups"] = a["groups"]

        rr = a.get("rule_raw", {})
        for fw, fw_w in COMPLIANCE_WEIGHTS.items():
            if rr.get(fw):
                compliance_hits[fw.upper().replace("_", "-")] += 1

        for tactic in a.get("mitre_tactics", []):
            mitre_seen.add(tactic)

        scored_alerts.append({
            "rule_id": rid,
            "level": a["level"],
            "sev_w": sw,
            "cat_m": cm,
            "base": round(base, 3),
            "recency": round(rf, 3),
            "score": round(alert_score, 3),
            "mins_ago": mins,
            "desc": a["desc"][:60],
            "groups": a["groups"],
            "location": a["location"],
        })

    compliance_impact = 0.0
    compliance_detail = {}
    for fw, count in compliance_hits.items():
        fw_key = fw.lower().replace("-", "_")
        w = COMPLIANCE_WEIGHTS.get(fw_key, 0.5)
        impact = w * math.log1p(count)
        compliance_impact += impact
        compliance_detail[fw] = round(impact, 2)

    mitre_impact = sum(MITRE_DANGER.get(t, 1.0) for t in mitre_seen)
    threat_score += compliance_impact + mitre_impact

    top_rules = sorted(rule_agg.items(), key=lambda x: -x[1]["score"])[:5]
    agent_name = ep_key.split("::")[0]
    service = ep_key.split("::")[-1] if "::" in ep_key else "unknown"

    return {
        "endpoint": ep_key,
        "agent_name": agent_name,
        "service": service,
        "threat_score": round(threat_score, 2),
        "base_score": round(threat_score - compliance_impact - mitre_impact, 2),
        "compliance_impact": round(compliance_impact, 2),
        "mitre_impact": round(mitre_impact, 2),
        "alert_count": len(alerts),
        "category_counts": dict(cat_counts),
        "compliance_detail": compliance_detail,
        "mitre_tactics": list(mitre_seen),
        "top_rules": [
            {
                "rule_id": rid,
                "level": info["level"],
                "description": info["desc"],
                "count": info["count"],
                "total_score": round(info["score"], 3),
            }
            for rid, info in top_rules
        ],
        "scored_alerts": scored_alerts,
    }


def score_all(grouped, now):
    results = []
    for ep_key, alerts in grouped.items():
        data = score_endpoint(ep_key, alerts, now)
        tier, badge = classify(data["threat_score"])
        results.append({"tier": tier, "badge": badge, **data})
    results.sort(key=lambda x: -x["threat_score"])
    return results


# --- Terminal report ---

SEP = "=" * 72
SEP2 = "-" * 72

def print_report(results, stats, now, hours):
    print()
    print(SEP)
    print("   SOC RISK DASHBOARD  --  ENDPOINT-BY-ENDPOINT BREAKDOWN")
    print(f"   Generated : {now.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"   Window    : last {hours}h   |   Endpoints: {len(results)}   |   Alerts: {stats['kept']}")
    print(f"   Formula   : Threat = sum[SevW * CatM * e^(-lt)] + Compliance + MITRE")
    print(SEP)

    print()
    hdr = f"  {'#':<4} {'ENDPOINT':<32} {'SCORE':>7}  {'TIER':<10}  {'ALERTS':>6}  {'BASE':>6}  {'COMP':>5}  {'MITRE':>5}"
    print(hdr)
    print(f"  {'-'*4} {'-'*32} {'-'*7}  {'-'*10}  {'-'*6}  {'-'*6}  {'-'*5}  {'-'*5}")
    for i, r in enumerate(results, 1):
        print(f"  {i:<4} {r['endpoint']:<32} {r['threat_score']:>7.2f}  "
              f"{r['badge']} {r['tier']:<8}  {r['alert_count']:>6}  "
              f"{r['base_score']:>6.2f}  {r['compliance_impact']:>5.2f}  {r['mitre_impact']:>5.1f}")

    print()
    for tier in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        grp = [r for r in results if r["tier"] == tier]
        if grp:
            names = ", ".join(r["endpoint"] for r in grp)
            print(f"  {grp[0]['badge']} {tier:<10}: {names}")

    print()
    print(SEP)
    print("  PER-ENDPOINT FORENSIC DETAIL")
    print(SEP)

    for r in results:
        print()
        print(f"  {r['badge']} {r['endpoint']}")
        print(f"     Agent   : {r['agent_name']}")
        print(f"     Service : {r['service']}")
        print(f"     Tier    : {r['tier']}")
        print(f"     Score   : {r['threat_score']:.2f}  "
              f"(Base={r['base_score']:.2f}  "
              f"Compliance={r['compliance_impact']:.2f}  "
              f"MITRE={r['mitre_impact']:.1f})")
        print(f"     Alerts  : {r['alert_count']}")
        print(f"  {SEP2}")

        print(f"  {'Rule':<6} {'Lvl':>3}  {'SevW':>4}  {'CatM':>4}  {'Cnt':>3}  "
              f"{'TotalScore':>10}  Description")
        print(f"  {'-'*6} {'-'*3}  {'-'*4}  {'-'*4}  {'-'*3}  {'-'*10}  {'-'*30}")
        for rule in r["top_rules"]:
            sw = sev_weight(rule["level"])
            raw_grps = next(
                (a["groups"] for a in r["scored_alerts"]
                 if a["rule_id"] == rule["rule_id"]), []
            )
            cm = cat_mult(raw_grps)
            print(f"  {rule['rule_id']:<6} {rule['level']:>3}  {sw:>4.1f}  {cm:>4.1f}  "
                  f"{rule['count']:>3}  {rule['total_score']:>10.3f}  "
                  f"{rule['description'][:30]}")

        print(f"  {'':6} {'':3}  {'':4}  {'':4}  "
              f"{r['alert_count']:>3}  {r['threat_score']:>10.2f}  <- THREAT INDEX")

        top3 = sorted(r["scored_alerts"], key=lambda x: -x["score"])[:3]
        print(f"\n  Recency decay snapshot (top 3 by score):")
        for a in top3:
            print(f"    Rule {a['rule_id']:<5}  "
                  f"base={a['base']:.2f}  x  "
                  f"e^(-0.02*{a['mins_ago']:.0f}min)={a['recency']:.3f}  "
                  f"->  {a['score']:.3f}pts")

        if r["category_counts"]:
            print(f"\n  Alert categories:")
            for cat, cnt in sorted(r["category_counts"].items(), key=lambda x: -x[1]):
                bar = "#" * min(cnt * 3, 28)
                print(f"    {cat:<32}  {cnt:>3}  {bar}")

        if r["compliance_detail"]:
            print(f"\n  Compliance impact:")
            for fw, impact in sorted(r["compliance_detail"].items(), key=lambda x: -x[1]):
                print(f"    {fw:<15}  +{impact:.2f}")

        if r["mitre_tactics"]:
            print(f"\n  MITRE ATT&CK tactics detected:")
            for t in r["mitre_tactics"]:
                print(f"    - {t}  (danger weight={MITRE_DANGER.get(t, '?')})")

    print()
    print(SEP)
    print("  SCORING FORMULA REFERENCE")
    print(SEP)
    print()
    print("  Threat_Index(E) = sum[ SevW(l) * CatM(g) * e^(-lambda * t) ]")
    print("                    + sum[ fw_weight * log(1+count) ]")
    print("                    + sum[ mitre_danger_weight ]")
    print()
    print("  SevW : level 1-7 -> 1.0 | 8-11 -> 3.0 | 12-15 -> 7.0")
    print("  CatM : rootcheck -> 2.5 | auth_fail -> 2.0 | brute -> 3.5 | malware -> 4.5")
    print("  lambda : 0.02/min  (30min ago = x0.55 | 2h ago = x0.09)")
    print("  Comp : HIPAA -> 3.0 | PCI-DSS -> 2.5 | GDPR -> 2.0 | NIST -> 1.5")
    print("  MITRE: Exfil -> 10 | Impact -> 9 | C2 -> 8 | LateralMove -> 8 | PrivEsc -> 7")
    print()
    print("  Tiers: LOW < 25 | MEDIUM 25-60 | HIGH 61-120 | CRITICAL > 120")
    print(SEP)
    print()


# --- JSON output ---

def write_json(results, stats, now):
    clean = []
    for r in results:
        clean.append({
            "endpoint": r["endpoint"],
            "agent_name": r["agent_name"],
            "service": r["service"],
            "score": r["threat_score"],
            "tier": r["tier"],
            "badge": r["badge"],
            "alert_count": r["alert_count"],
            "base_score": r["base_score"],
            "compliance_impact": r["compliance_impact"],
            "mitre_impact": r["mitre_impact"],
            "category_counts": r["category_counts"],
            "compliance_detail": r["compliance_detail"],
            "mitre_tactics": r["mitre_tactics"],
            "top_rules": r["top_rules"],
        })

    out = {
        "generated_at": now.isoformat(),
        "formula": "Threat = sum[SevW*CatM*e^(-lt)] + Compliance(log-scaled) + MITRE",
        "stats": stats,
        "endpoints": clean,
    }
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"[output] -> {os.path.abspath(OUTPUT_FILE)}  ({len(clean)} endpoints)")


# --- Main ---

def main():
    if not os.path.isfile(ALERTS_FILE):
        print(f"[ERROR] File not found: {ALERTS_FILE}")
        print("        Edit ALERTS_FILE at top of script.")
        sys.exit(1)

    print(f"[parser] Reading  : {ALERTS_FILE}")
    print(f"[parser] Window   : last {TIME_WINDOW_HOURS}h")

    alerts, stats, now = load_alerts(ALERTS_FILE, TIME_WINDOW_HOURS)

    print(f"[parser] Lines    : {stats['total']}")
    print(f"[parser] Kept     : {stats['kept']}  |  Bad: {stats['bad']}  |  Old: {stats['old']}")

    if not alerts:
        print("[WARN] No alerts in window. Increase TIME_WINDOW_HOURS.")
        sys.exit(0)

    grouped = split_into_endpoints(alerts)
    print(f"[parser] Sub-endpoints from location split: {len(grouped)}")
    for k, v in grouped.items():
        print(f"           {k:<45}  {len(v)} alerts")

    if DEMO_MODE:
        physical_agents = set(a["agent"] for a in alerts)
        if len(physical_agents) <= 1:
            print(f"\n[demo] Only {len(physical_agents)} physical agent -- injecting demo endpoints")
            demo = inject_demo_endpoints(alerts, now)
            grouped.update(demo)
            total_demo = sum(len(v) for v in demo.values())
            print(f"[demo] Added {len(demo)} endpoints  ({total_demo} synthetic alerts)")

    print()
    results = score_all(grouped, now)
    print_report(results, stats, now, TIME_WINDOW_HOURS)
    write_json(results, stats, now)


if __name__ == "__main__":
    main()
