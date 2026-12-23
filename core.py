"""Core logic (no UI framework): parsers, enrichment, scoring, Ollama, rescan, report."""
import csv
import functools
import hashlib
import io
import json
import os
import re
import threading
import time
import urllib.request
from collections import defaultdict
from datetime import datetime
from urllib.parse import urlparse

try:
    from defusedxml import ElementTree as ET  # safe against XML bombs
except ImportError:  # pragma: no cover
    import xml.etree.ElementTree as ET

def ttl_cache(ttl_ok, ttl_fail=300):
    """Tiny cache: success results live ttl_ok seconds, failures ttl_fail seconds."""
    def deco(fn):
        store, lock = {}, threading.Lock()

        @functools.wraps(fn)
        def wrapper(*args):
            now = time.time()
            with lock:
                hit = store.get(args)
                if hit and hit[0] > now:
                    return hit[1]
            res = fn(*args)
            ok = (res[-1] == "ok") if isinstance(res, tuple) else res is not None
            with lock:
                store[args] = (now + (ttl_ok if ok else ttl_fail), res)
            return res
        wrapper.clear = lambda: store.clear()
        return wrapper
    return deco


# ==============================================================================
# CONSTANTS
# ==============================================================================
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_W = {"CRITICAL": 30, "HIGH": 22, "MEDIUM": 12, "LOW": 4, "INFO": 1}
CRIT_W = {"critical": 25, "high": 18, "medium": 9, "low": 4}
EST_CVSS = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5, "INFO": 0.0}
EST_EPSS_PTS = {"CRITICAL": 6, "HIGH": 4, "MEDIUM": 2, "LOW": 1, "INFO": 0}
EXPOSURES = ["internet-facing", "internal", "internal-vpn"]
CRITICALITIES = ["critical", "high", "medium", "low"]
ASSET_COLS = ["asset", "exposure", "business_criticality", "data_classification", "owner"]
DEFAULT_ASSET = {"exposure": "internal", "business_criticality": "medium",
                 "data_classification": "General", "owner": "Unassigned"}
SAMPLE_ASSETS = {
    "payment-gateway": {"exposure": "internet-facing", "business_criticality": "critical",
                        "data_classification": "PCI-DSS / Cardholder Data", "owner": "Checkout Squad"},
    "internal-wiki": {"exposure": "internal-vpn", "business_criticality": "low",
                      "data_classification": "Internal Docs", "owner": "IT Ops"},
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
CSV_FIELDS = ["title", "severity", "asset", "cve", "cwe", "location", "description", "fix"]
REQUIRED_AI_KEYS = ["contextual_priority", "priority_rationale",
                    "plain_language_explanation", "remediation_steps"]

DEFAULT_WEIGHTS = {"sev": 1.0, "asset": 1.0, "exposure": 1.0, "intel": 1.0, "cvss": 1.0}

SAMPLE_TRIVY = {"Results": [
    {"Target": "payment-gateway:latest", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-3094", "PkgName": "xz-utils", "InstalledVersion": "5.6.0",
         "FixedVersion": "5.6.1", "Severity": "CRITICAL", "Title": "Malicious backdoor in xz-utils",
         "CVSS": {"nvd": {"V3Score": 10.0}}},
        {"VulnerabilityID": "CVE-2023-44487", "PkgName": "golang.org/x/net", "InstalledVersion": "0.15.0",
         "FixedVersion": "0.17.0", "Severity": "HIGH", "Title": "HTTP/2 Rapid Reset DoS",
         "CVSS": {"nvd": {"V3Score": 7.5}}}]},
    {"Target": "internal-wiki:1.2", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2023-38545", "PkgName": "curl", "InstalledVersion": "8.3.0",
         "FixedVersion": "8.4.0", "Severity": "HIGH", "Title": "SOCKS5 heap buffer overflow",
         "CVSS": {"nvd": {"V3Score": 9.8}}}]}]}

SAMPLE_SEMGREP = {"version": "1.0", "errors": [], "results": [
    {"check_id": "python.lang.security.audit.sqli.psycopg-sqli", "path": "payment-gateway/api/checkout.py",
     "start": {"line": 42}, "extra": {"severity": "ERROR", "message": "Unsanitized user input concatenated into SQL query.",
                                      "metadata": {"cwe": ["CWE-89: SQL Injection"]}}},
    {"check_id": "python.lang.security.audit.sqli.psycopg-sqli", "path": "payment-gateway/api/refunds.py",
     "start": {"line": 88}, "extra": {"severity": "ERROR", "message": "Unsanitized refund_id passed to raw SQL execute().",
                                      "metadata": {"cwe": ["CWE-89: SQL Injection"]}}},
    {"check_id": "python.flask.security.audit.xss.template-unescaped", "path": "internal-wiki/views/profile.py",
     "start": {"line": 19}, "extra": {"severity": "WARNING", "message": "Unescaped bio field rendered in template.",
                                      "metadata": {"cwe": ["CWE-79: Cross-site Scripting"]}}}]}


# ==============================================================================
# HELPERS
# ==============================================================================
def cve_url(c):
    return f"https://nvd.nist.gov/vuln/detail/{c}"


def cwe_url(c):
    return f"https://cwe.mitre.org/data/definitions/{c.replace('CWE-', '').strip()}.html"


def to_float(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def sev_from_cvss(x):
    if x is None:
        return None
    return "CRITICAL" if x >= 9 else "HIGH" if x >= 7 else "MEDIUM" if x >= 4 else "LOW" if x > 0 else "INFO"


def norm_sev(s):
    m = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "ERROR": "HIGH", "MEDIUM": "MEDIUM", "MODERATE": "MEDIUM",
         "WARNING": "MEDIUM", "LOW": "LOW", "NOTE": "LOW", "INFO": "INFO", "INFORMATIONAL": "INFO",
         "NONE": "INFO", "UNKNOWN": "MEDIUM"}
    return m.get(str(s or "").strip().upper(), "MEDIUM")


def first_cwe(x):
    m = re.search(r"CWE[-_/ ]?(\d+)", str(x or ""), re.I)
    return f"CWE-{int(m.group(1))}" if m else ""


def strip_html(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", str(s or ""))).strip()


def clean_asset(name):
    name = re.sub(r"^file://", "", str(name or "").strip().replace("\\", "/")).rstrip("/")
    base = name.split("/")[-1] if name else ""
    base = re.split(r"[:@ ]", base)[0]
    return "" if base in (".", "..") else base


def path_asset(path, fallback):
    p = re.sub(r"^file://", "", str(path or "").replace("\\", "/"))
    p = re.sub(r"^(\./)+", "", p)
    if not p or p.startswith("/") or re.match(r"^[A-Za-z]:/", p):
        return fallback
    return p.split("/")[0] if "/" in p else fallback


def make_finding(tool, asset, fid, title, severity, location="", cve="", cwe="", cvss=None,
                 description="", fix="", references=None, patterns=None):
    cve = str(cve or "").upper()
    cve = cve if cve.startswith("CVE-") else ""
    cwe = first_cwe(cwe)
    pats = [p for p in (patterns or ([cwe] if cwe else [])) if p]
    if cve:
        pats.append(cve)
    return {"tool": tool, "asset": asset or "unknown-asset", "id": str(fid), "title": str(title)[:300],
            "severity": norm_sev(severity), "location": str(location), "cve": cve, "cwe": cwe,
            "cvss": cvss, "description": str(description or "")[:1500], "fix": str(fix or ""),
            "references": [r for r in (references or []) if str(r).startswith("http")][:5],
            "patterns": pats}


# ==============================================================================
# PARSERS
# ==============================================================================
def parse_trivy(d, fb):
    out = []
    art = clean_asset(d.get("ArtifactName"))
    for res in d.get("Results") or []:
        asset = art or clean_asset(res.get("Target")) or fb
        for v in res.get("Vulnerabilities") or []:
            cvss = None
            for src in (v.get("CVSS") or {}).values():
                s = to_float(src.get("V3Score"))
                s = s if s is not None else to_float(src.get("V2Score"))
                if s is not None:
                    cvss = max(cvss or 0.0, s)
            pkg, fixed = v.get("PkgName", ""), v.get("FixedVersion") or ""
            vid = v.get("VulnerabilityID", "")
            fix = (f"Upgrade {pkg} to {fixed}." if fixed else
                   "No fixed version published; apply mitigations or replace the package.")
            out.append(make_finding(
                "Trivy", asset, vid, v.get("Title") or strip_html(v.get("Description"))[:120] or vid,
                v.get("Severity"), f"{pkg} {v.get('InstalledVersion', '')}".strip(), cve=vid,
                cwe=" ".join(v.get("CweIDs") or []), cvss=cvss, description=v.get("Description"), fix=fix,
                references=[v.get("PrimaryURL")], patterns=[f"PKG:{pkg}", first_cwe(" ".join(v.get("CweIDs") or []))]))
        for m in res.get("Misconfigurations") or []:
            out.append(make_finding(
                "Trivy", asset, m.get("ID", "MISCONFIG"), m.get("Title", "Misconfiguration"),
                m.get("Severity"), res.get("Target", ""), description=m.get("Description"),
                fix=m.get("Resolution"), references=[m.get("PrimaryURL")],
                patterns=[f"MISCONFIG:{m.get('ID', '')}"]))
        for s in res.get("Secrets") or []:
            out.append(make_finding(
                "Trivy", asset, s.get("RuleID", "SECRET"), s.get("Title", "Secret exposed"),
                s.get("Severity"), f"{res.get('Target', '')}:{s.get('StartLine', '')}",
                fix="Rotate the exposed secret and remove it from source control.",
                patterns=[f"SECRET:{s.get('RuleID', '')}"]))
    return out


def parse_semgrep(d, fb):
    out = []
    for r in d.get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe = first_cwe(meta.get("cwe"))
        path = r.get("path", "")
        line = (r.get("start") or {}).get("line", "")
        rule = r.get("check_id", "")
        refs = meta.get("references") or []
        refs = [refs] if isinstance(refs, str) else refs
        fix = extra.get("fix") or meta.get("fix") or (
            f"Review the flagged code and apply the secure-coding fix for {cwe}." if cwe else
            "Review the flagged code and apply the secure-coding fix.")
        out.append(make_finding(
            "Semgrep", path_asset(path, fb), f"{cwe or rule.split('.')[-1]} @ {path}:{line}",
            extra.get("message", rule), extra.get("severity"), f"{path}:{line}", cwe=cwe,
            description=extra.get("message"), fix=fix, references=refs, patterns=[cwe, f"RULE:{rule}"]))
    return out


def parse_sarif(d, fb):
    out = []
    for run in d.get("runs") or []:
        drv = (run.get("tool") or {}).get("driver") or {}
        tool = drv.get("name", "SARIF")
        rules = drv.get("rules") or []
        rmap = {r.get("id"): r for r in rules}
        for r in run.get("results") or []:
            rid = r.get("ruleId") or ""
            idx = r.get("ruleIndex")
            rule = rmap.get(rid) or (rules[idx] if isinstance(idx, int) and idx < len(rules) else {})
            rid = rid or rule.get("id", "rule")
            props = rule.get("properties") or {}
            cwe = first_cwe(" ".join(map(str, props.get("tags") or [])) + " " + rid)
            sec = to_float(props.get("security-severity"))
            level = r.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            sev = sev_from_cvss(sec) if sec is not None else norm_sev(level)
            msg = (r.get("message") or {}).get("text", "")
            title = (rule.get("shortDescription") or {}).get("text") or msg[:120] or rid
            loc0 = ((r.get("locations") or [{}])[0].get("physicalLocation")) or {}
            uri = (loc0.get("artifactLocation") or {}).get("uri", "")
            line = (loc0.get("region") or {}).get("startLine", "")
            location = f"{uri}:{line}" if line else uri
            fix = strip_html((rule.get("help") or {}).get("text", ""))[:400] or (
                "Review the flagged location and apply the vendor or secure-coding fix.")
            out.append(make_finding(
                tool, path_asset(uri, fb), f"{rid} @ {location}" if location else rid, title, sev, location,
                cve=rid, cwe=cwe, cvss=sec, description=msg, fix=fix, references=[rule.get("helpUri")],
                patterns=[cwe, f"RULE:{rid}"]))
    return out


def parse_zap(d, fb):
    out = []
    sites = d.get("site") or []
    sites = [sites] if isinstance(sites, dict) else sites
    for s in sites:
        host = urlparse(s.get("@name", "")).netloc or s.get("@name") or fb
        for a in s.get("alerts") or []:
            sev = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH"}.get(str(a.get("riskcode", "2")), "MEDIUM")
            insts = a.get("instances") or []
            loc = insts[0].get("uri", "") if insts else ""
            if len(insts) > 1:
                loc += f" (+{len(insts) - 1} more)"
            cweid = str(a.get("cweid", ""))
            cwe = f"CWE-{cweid}" if cweid not in ("", "0", "-1") else ""
            name = a.get("name") or a.get("alert", "ZAP alert")
            out.append(make_finding(
                "OWASP ZAP", host, f"ZAP-{a.get('pluginid', name)}", name, sev, loc, cwe=cwe,
                description=strip_html(a.get("desc")), fix=strip_html(a.get("solution")),
                references=re.findall(r"https?://[^\s<]+", a.get("reference", "")),
                patterns=[cwe, f"ZAP:{name}"]))
    return out


def parse_nmap(text, fb):
    out = []
    root = ET.fromstring(text)
    for h in root.findall("host"):
        addr = h.find("address")
        ip = addr.get("addr") if addr is not None else fb
        hn = h.find("hostnames/hostname")
        asset = hn.get("name") if hn is not None else ip
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            port, proto = p.get("portid"), p.get("protocol")
            svc = p.find("service")
            sname = svc.get("name", "") if svc is not None else ""
            ver = " ".join(x for x in [svc.get("product", ""), svc.get("version", "")] if x) if svc is not None else ""
            loc = f"{port}/{proto} {sname} {ver}".strip()
            out.append(make_finding(
                "Nmap", asset, f"PORT-{port}/{proto}", f"Open port {port}/{proto} ({sname})", "INFO", loc,
                description=f"Open service detected: {loc}",
                fix="Close the port or restrict access with firewall rules if the service is not required.",
                patterns=[f"SERVICE:{sname}"]))
            for sc in p.findall("script"):
                seen = set()
                for m in re.finditer(r"(CVE-\d{4}-\d{4,7})(?:\s+(\d+\.\d+))?", sc.get("output", "")):
                    cve = m.group(1)
                    if cve in seen:
                        continue
                    seen.add(cve)
                    cvss = to_float(m.group(2))
                    out.append(make_finding(
                        "Nmap", asset, cve, f"{cve} reported by Nmap script {sc.get('id', '')} on {loc}",
                        sev_from_cvss(cvss) or "MEDIUM", loc, cve=cve, cvss=cvss,
                        fix="Patch or upgrade the affected service.", patterns=[f"SERVICE:{sname}"]))
    return out


def guess_csv_mapping(cols):
    hints = {"title": ["title", "name", "summary", "vulnerability", "issue"],
             "severity": ["severity", "risk", "priority", "cvss"],
             "asset": ["asset", "host", "ip", "target", "hostname", "component"],
             "cve": ["cve"], "cwe": ["cwe"],
             "location": ["location", "path", "file", "url", "port"],
             "description": ["description", "detail", "synopsis"],
             "fix": ["fix", "solution", "remediation", "recommendation"]}
    guess = {}
    for field, keys in hints.items():
        for c in cols:
            if any(k in c.lower() for k in keys) and c not in guess.values():
                guess[field] = c
                break
    return guess


def csv_columns(text):
    return list(csv.DictReader(io.StringIO(text)).fieldnames or [])


def parse_csv(text, mapping, fb):
    reader = csv.DictReader(io.StringIO(text))
    cols = list(reader.fieldnames or [])
    mapping = mapping or guess_csv_mapping(cols)
    get = lambda row, k: (row.get(mapping[k]) or "").strip() if k in mapping else ""
    out = []
    for row in reader:
        sev_raw = get(row, "severity")
        num = to_float(sev_raw)
        sev = sev_from_cvss(num) if num is not None else norm_sev(sev_raw)
        cve, cwe = get(row, "cve"), get(row, "cwe")
        title = get(row, "title") or cve or "Finding"
        out.append(make_finding(
            "CSV import", get(row, "asset") or fb, cve or title[:60], title, sev, get(row, "location"),
            cve=cve, cwe=cwe, cvss=num, description=get(row, "description"), fix=get(row, "fix"),
            patterns=[first_cwe(cwe)] if cwe else [f"TITLE:{title[:60]}"]))
    return out


def detect_format(name, raw):
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
    if name.lower().endswith(".csv"):
        return "csv", text
    if text.lstrip().startswith("<"):
        return ("nmap" if "<nmaprun" in text[:3000] else "unknown"), text
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        return "unknown", text
    if isinstance(d, dict):
        if "runs" in d:
            return "sarif", d
        if any(k in d for k in ("Results", "ArtifactName", "SchemaVersion")):
            return "trivy", d
        if "site" in d:
            return "zap", d
        if "results" in d:
            return "semgrep", d
    return "unknown", d


def parse_file(name, raw, override, mapping_json):
    """Returns (format, findings, error)."""
    fb = override or clean_asset(os.path.splitext(name)[0]) or "unknown-asset"
    try:
        fmt, payload = detect_format(name, raw)
        if fmt == "trivy":
            fs = parse_trivy(payload, fb)
        elif fmt == "semgrep":
            fs = parse_semgrep(payload, fb)
        elif fmt == "sarif":
            fs = parse_sarif(payload, fb)
        elif fmt == "zap":
            fs = parse_zap(payload, fb)
        elif fmt == "nmap":
            fs = parse_nmap(payload, fb)
        elif fmt == "csv":
            fs = parse_csv(payload, json.loads(mapping_json) if mapping_json else {}, fb)
        else:
            return "unknown", [], "Unrecognized format. Export as JSON, SARIF, Nmap XML or CSV."
    except Exception as e:  # surface parser errors in the UI instead of crashing
        return "error", [], f"{type(e).__name__}: {e}"
    seen = {}
    for f in fs:
        if override:
            f["asset"] = override
        f["key"] = hashlib.sha1(f"{f['tool']}|{f['asset']}|{f['id']}|{f['location']}".encode()).hexdigest()[:12]
        # Fingerprint for rescan comparison: ignores line numbers and installed versions
        id_base = re.sub(r" @ .*$", "", f["id"])
        pat0 = f["patterns"][0] if f["patterns"] else ""
        loc = pat0 if f["tool"] == "Trivy" and pat0.startswith("PKG:") else re.sub(r":L?\d+$", "", f["location"])
        fp_base = f"{f['tool']}|{f['asset']}|{id_base}|{loc}"
        n = seen.get(fp_base, 0)
        seen[fp_base] = n + 1
        f["fp"] = hashlib.sha1(f"{fp_base}|{n}".encode()).hexdigest()[:12]
    return fmt, fs, ""


# ==============================================================================
# ENRICHMENT + SCORING
# ==============================================================================
def _get_json(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": "vuln-mgmt-prototype"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


@ttl_cache(86400)
def fetch_kev():
    try:
        d = _get_json(KEV_URL)
        return sorted(v["cveID"] for v in d.get("vulnerabilities", [])), "ok"
    except Exception as e:
        return [], f"unavailable ({type(e).__name__})"


@ttl_cache(86400)
def fetch_epss(cves):
    out = {}
    try:
        for i in range(0, len(cves), 80):
            d = _get_json(EPSS_URL + ",".join(cves[i:i + 80]))
            for row in d.get("data", []):
                out[row["cve"]] = float(row["epss"])
        return out, "ok"
    except Exception as e:
        return out, f"unavailable ({type(e).__name__})"


def score_to_priority(score):
    return "P1 - Critical" if score >= 75 else "P2 - High" if score >= 60 else \
        "P3 - Medium" if score >= 45 else "P4 - Low"


def score_findings(findings, assets, kev, epss, weights=None):
    w = {**DEFAULT_WEIGHTS, **(weights or {})}
    amap = {r["asset"]: r for r in assets}
    kev = set(kev)
    out = []
    for f in findings:
        g = dict(f)
        a = amap.get(g["asset"]) or {**DEFAULT_ASSET, "asset": g["asset"]}
        g["asset_context"] = {k: a.get(k, DEFAULT_ASSET.get(k)) for k in DEFAULT_ASSET}
        cvss_src = "scan" if g["cvss"] is not None else "estimated"
        cvss = g["cvss"] if g["cvss"] is not None else EST_CVSS[g["severity"]]
        is_kev = g["cve"] in kev
        e = epss.get(g["cve"])
        g["intel"] = {"kev": is_kev, "epss": e, "cvss": cvss, "cvss_source": cvss_src}
        raw = {
            "sev": SEV_W[g["severity"]],
            "asset": CRIT_W.get(g["asset_context"]["business_criticality"], 9),
            "exposure": 10 if g["asset_context"]["exposure"] == "internet-facing" else 0,
            "intel": 15 if is_kev else (int(e * 10) if e is not None else EST_EPSS_PTS[g["severity"]]),
            "cvss": float(cvss),
        }
        g["raw_parts"] = raw
        pts = {k: int(v * w[k] + 0.5) for k, v in raw.items()}
        g["score_parts"] = pts
        g["baseline_score"] = max(0, min(sum(pts.values()), 100))
        refs = ([cve_url(g["cve"])] if g["cve"] else []) + ([cwe_url(g["cwe"])] if g["cwe"] else [])
        g["allowed_references"] = list(dict.fromkeys(refs + g["references"]))
        out.append(g)
    out.sort(key=lambda x: x["baseline_score"], reverse=True)
    for i, g in enumerate(out, 1):
        g["risk_rank"] = i
    for i, g in enumerate(sorted(out, key=lambda x: (-x["intel"]["cvss"], -SEV_W[x["severity"]])), 1):
        g["cvss_rank"] = i
    return out


def snapshot(scored, label=""):
    return {"label": label or "baseline", "saved_at": datetime.now().isoformat(timespec="seconds"),
            "findings": {f["fp"]: {"id": f["id"], "title": f["title"], "asset": f["asset"], "tool": f["tool"],
                                   "severity": f["severity"], "score": f["baseline_score"],
                                   "location": f["location"]} for f in scored}}


def compare_scans(base_snap, scored):
    cur = {f["fp"]: f for f in scored}
    old = base_snap.get("findings", {})
    fixed = [v for k, v in old.items() if k not in cur]
    new = [f for k, f in cur.items() if k not in old]
    persisting = [(old[k], cur[k]) for k in cur if k in old]
    return fixed, new, persisting


def rescan_markdown(base_snap, fixed, new, persisting):
    total = len(base_snap.get("findings", {}))
    pct = round(100 * len(fixed) / total) if total else 0
    L = ["## 5. Rescan Comparison",
         f"Baseline `{base_snap.get('label', 'baseline')}` ({base_snap.get('saved_at', '')}): "
         f"{len(fixed)} fixed ({pct}% of baseline), {len(new)} new, {len(persisting)} persisting.", ""]
    if fixed:
        L += ["**Fixed**"] + [f"- {v['id']} ({v['asset']})" for v in fixed[:15]] + [""]
    if new:
        L += ["**New**"] + [f"- {f['id']} ({f['asset']}), score {f['baseline_score']}" for f in new[:15]] + [""]
    return "\n".join(L)


# ==============================================================================
# OLLAMA AI (graceful fallback)
# ==============================================================================
def strip_think(t):
    return re.sub(r"<think>.*?</think>", "", t, flags=re.S).strip()


def extract_json(t):
    t = strip_think(t)
    m = re.search(r"\{.*\}", t, flags=re.S)
    return m.group(0) if m else t


@ttl_cache(10, 10)
def ollama_models(base):
    try:
        return [m["name"] for m in _get_json(f"{base.rstrip('/')}/api/tags", timeout=3).get("models", [])]
    except Exception:
        return None


def call_ollama(base, model, prompt, timeout, expect_json=True):
    payload = {"model": model, "prompt": prompt, "stream": False, "options": {"temperature": 0.2}}
    if expect_json:
        payload["format"] = "json"
    req = urllib.request.Request(f"{base.rstrip('/')}/api/generate", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode()).get("response", "").strip(), True
    except Exception as e:
        return str(e), False


def fallback_analysis(f):
    c = f["asset_context"]
    steps = [f["fix"]] if f["fix"] else [f"Review {f['location'] or f['asset']} and apply the vendor or secure-coding fix."]
    steps.append("See the references for official guidance.")
    return {"contextual_priority": score_to_priority(f["baseline_score"]),
            "priority_rationale": (f"[Fallback] Baseline score {f['baseline_score']}/100 on "
                                   f"{c['business_criticality']} asset ({c['exposure']})."),
            "plain_language_explanation": f"[Fallback] {f['title']}",
            "remediation_steps": steps, "_ai_status": "Fallback"}



def analyze_finding(f, base, model, timeout):
    slim = {
        k: f[k] for k in (
            "id", "title", "tool", "asset", "location", "severity",
            "cve", "cwe", "fix", "asset_context", "intel",
            "baseline_score", "allowed_references"
        )
    }
    slim["description"] = f["description"][:500]

    prompt = f"""You are a senior AppSec & Vulnerability Management analyst.

Analyze ONLY the supplied vulnerability data.

STRICT EVIDENCE RULES:
1. Treat the supplied finding and intelligence data as the only source of truth.
2. Never invent or assume CVE IDs, CVSS scores, EPSS values, affected assets,
   software versions, business criticality or exposure.
3. Do not claim exploitation is likely unless the supplied intelligence supports it.
4. Use the supplied fix as the primary remediation guidance when available.
5. Do not recommend a specific software version unless it is present in the supplied data.
6. If information is missing, explicitly state that it is unavailable.
7. Separate observed facts from general security recommendations.
8. Do not invent URLs or claim that a recommendation has been verified.

Return ONLY valid JSON with these keys:
- "contextual_priority": "P1 - Critical", "P2 - High",
  "P3 - Medium", or "P4 - Low"
- "priority_rationale": One sentence combining supplied technical
  severity, exploit intelligence and business context.
- "plain_language_explanation": Two simple sentences for a developer.
- "remediation_steps": A list of 2-3 practical steps supported by
  the supplied finding data.

Finding data:
{json.dumps(slim, indent=2)}
"""

    raw, ok = call_ollama(base, model, prompt, timeout)

    if ok:
        try:
            p = json.loads(extract_json(raw))

            if (
                isinstance(p, dict)
                and all(k in p for k in REQUIRED_AI_KEYS)
                and isinstance(p["remediation_steps"], list)
                and 2 <= len(p["remediation_steps"]) <= 3
                and all(isinstance(s, str) and s.strip()
                        for s in p["remediation_steps"])
                and all(isinstance(p[k], str) and p[k].strip()
                        for k in (
                            "contextual_priority",
                            "priority_rationale",
                            "plain_language_explanation"
                        ))
            ):
                p["remediation_steps"] = [
                    s.strip() for s in p["remediation_steps"]
                ]

                p["contextual_priority"] = score_to_priority(
                    f["baseline_score"]
                )

                p["_ai_status"] = "AI Generated"
                return p

        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    return fallback_analysis(f)

def pattern_table(findings):
    groups = defaultdict(list)
    for f in findings:
        for p in set(f["patterns"]):
            groups[p].append(f)
    rows = [{"pattern": p, "count": len(fs), "assets": ", ".join(sorted({x["asset"] for x in fs})),
             "max_score": max(x["baseline_score"] for x in fs)}
            for p, fs in groups.items() if len(fs) > 1]
    return sorted(rows, key=lambda r: (-r["count"], -r["max_score"]))


def summarize_patterns(rows, base, model, timeout):
    if not rows:
        return "No pattern repeats more than once.", "Deterministic"
    facts = "\n".join(f"- {r['pattern']}: {r['count']} findings (assets: {r['assets']})" for r in rows[:15])
    prompt = ("You are a vulnerability management analyst. Using ONLY these grouped facts, write 2-3 bullet "
              f"points on recurring patterns and one systemic fix. Plain text, no JSON.\n\n{facts}\n")
    raw, ok = call_ollama(base, model, prompt, timeout, expect_json=False)
    return (strip_think(raw), "AI Generated") if ok and raw else ("AI summary unavailable (Ollama not reachable).", "Fallback")


# ==============================================================================
# REPORT
# ==============================================================================
def build_report(scored, get_ai, top_n, model, pat_df, pat_summary, intel_status, notes="", extra_md=""):
    top = scored[:top_n]
    est = sum(1 for f in scored if f["intel"]["cvss_source"] == "estimated")
    L = ["# AI-Assisted Vulnerability Management Report",
         f"> Model: `{model}` | Findings: {len(scored)} | AI top-N: {len(top)}",
         f"> Intel: {intel_status}. CVSS estimated from severity for {est} finding(s) lacking a scanner score.",
         *([f"> {notes}"] if notes else []),
         "", "## 1. Top Priorities", "| # | Finding | Asset | Tool | Score | AI Priority |",
         "|---|---------|-------|------|-------|-------------|"]
    for i, f in enumerate(top, 1):
        L.append(f"| {i} | {f['id']} | {f['asset']} | {f['tool']} | {f['baseline_score']} | "
                 f"{get_ai(f)['contextual_priority']} |")
    L += ["", "## 2. Plain-Language Explanations"]
    for f in top:
        a = get_ai(f)
        L += [f"### {f['id']} ({a['_ai_status']})", f"**Why it ranks here:** {a['priority_rationale']}",
              f"{a['plain_language_explanation']}", ""]
    L += ["## 3. Remediation Steps + Trusted References"]
    for f in top:
        a = get_ai(f)
        L.append(f"### {f['id']} (Owner: {f['asset_context']['owner']})")
        L += [f"- {s}" for s in a["remediation_steps"]]
        L += [f"- References: {', '.join(f['allowed_references']) or 'none available'}", ""]
    L += ["## 4. Recurring Vulnerability Patterns",
          (md_table(pat_df) if pat_df else "No recurring patterns."), "", pat_summary or ""]
    if extra_md:
        L += ["", extra_md]
    return "\n".join(L)


def md_table(rows):
    cols = list(rows[0].keys())
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    out += ["| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows]
    return "\n".join(out)
