"""OT/IT segmentasyon denetimi: politika (intent) ile gözlenen akışı karşılaştırır.

Üç durumlu çıktı: kanit / bilinmiyor / uygunsuz. Statik analiz yalıtımı KANITLAMAZ;
yalnız politikanın niyeti ile gözlenen akışın uyumunu gösterir. Bu bir sızma testi değildir.
"""
from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

STATES = ("kanit", "bilinmiyor", "uygunsuz")
DISCLAIMER = ("Bu rapor statik bir politika-akış karşılaştırmasıdır; yalıtımı kanıtlamaz, "
              "sızma testi veya uygunluk görüşü değildir.")


@dataclass
class Rule:
    src: str
    dst: str
    port: str
    decision: str  # allow | deny


@dataclass
class Flow:
    src: str
    dst: str
    port: str
    count: int
    source: str


@dataclass
class Finding:
    src: str
    dst: str
    port: str
    count: int
    state: str
    reason: str


def sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    h.update(Path(path).read_bytes())
    return h.hexdigest()


def _scalar(s: str):
    s = s.strip()
    if s.startswith(("'", '"')) and s.endswith(("'", '"')) and len(s) > 1:
        return s[1:-1]
    return s


def parse_policy(path: str | Path) -> dict:
    """Küçük YAML alt kümesi: zones listesi + allow/deny kural listeleri (JSON da kabul)."""
    p = Path(path)
    if p.suffix.lower() == ".json":
        data = json.loads(p.read_text(encoding="utf-8"))
        rules: list[Rule] = []
        if isinstance(data.get("rules"), list):
            for row in data["rules"]:
                rules.append(Rule(str(row.get("src", "")).lower(), str(row.get("dst", "")).lower(),
                                  str(row.get("port", "*")), str(row.get("decision", "allow"))))
        else:
            for key, decision in (("allow", "allow"), ("deny", "deny")):
                for row in data.get(key) or []:
                    if isinstance(row, dict):
                        rules.append(Rule(str(row.get("src", "")).lower(), str(row.get("dst", "")).lower(),
                                          str(row.get("port", "*")), decision))
        _validate(rules)
        return {"zones": data.get("zones", []), "rules": rules}
    zones: list[str] = []
    rules: list[Rule] = []
    section = None
    current: dict | None = None
    for raw in p.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = raw.rstrip()
        indent = len(line) - len(line.lstrip(" "))
        txt = line.strip()
        if indent == 0 and txt.endswith(":"):
            section = txt[:-1].strip().lower()
            current = None
            continue
        if section == "zones" and txt.startswith("- "):
            zones.append(_scalar(txt[2:]))
            continue
        if section in ("allow", "deny"):
            if txt.startswith("- "):
                item = txt[2:].strip()
                current = {}
                rules.append(Rule("", "", "", "allow" if section == "allow" else "deny"))
                if item.startswith("{") and item.endswith("}"):
                    for part in item[1:-1].split(","):
                        if ":" in part:
                            k, _, v = part.partition(":")
                            current[k.strip()] = _scalar(v)
                            _apply(rules[-1], current)
                elif ":" in item:
                    k, _, v = item.partition(":")
                    current[k.strip()] = _scalar(v)
                    _apply(rules[-1], current)
            elif ":" in txt and current is not None:
                k, _, v = txt.partition(":")
                current[k.strip()] = _scalar(v)
                _apply(rules[-1], current)
    _validate(rules)
    return {"zones": zones, "rules": rules}


def _validate(rules: list[Rule]) -> None:
    """Boş src/dst'li kural sessizce geçmesin: politika niyeti kaybolmasın."""
    bad = [r for r in rules if not r.src or not r.dst]
    if bad:
        raise ValueError(f"geçersiz kural: {len(bad)} satırda src/dst boş")


def _apply(rule: Rule, data: dict) -> None:
    rule.src = data.get("src", rule.src).lower()
    rule.dst = data.get("dst", rule.dst).lower()
    rule.port = str(data.get("port", rule.port or "*"))


def load_observed(path: str | Path) -> list[Flow]:
    rows = []
    with Path(path).open(newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            rows.append(Flow(r["src"].strip().lower(), r["dst"].strip().lower(),
                             str(r.get("port", "*")).strip(), int(r.get("count", 0) or 0),
                             r.get("source", "")))
    return rows


def _match(rule: Rule, f: Flow) -> bool:
    if rule.src not in (f.src, "*") or rule.dst not in (f.dst, "*"):
        return False
    return rule.port in (f.port, "*")


def check(policy: dict, flows: list[Flow]) -> list[Finding]:
    rules: list[Rule] = policy["rules"]
    zones = {z.lower() for z in policy.get("zones", [])}
    out: list[Finding] = []
    for f in flows:
        if zones and (f.src not in zones or f.dst not in zones):
            out.append(Finding(f.src, f.dst, f.port, f.count, "bilinmiyor", "zone politika envanterinde yok"))
            continue
        hits = [r for r in rules if _match(r, f)]
        deny = [r for r in hits if r.decision == "deny"]
        allow = [r for r in hits if r.decision == "allow"]
        if deny:
            out.append(Finding(f.src, f.dst, f.port, f.count, "uygunsuz",
                               f"politika reddediyor ({deny[0].src}->{deny[0].dst}:{deny[0].port})"))
        elif allow:
            out.append(Finding(f.src, f.dst, f.port, f.count, "kanit",
                               f"politika izin veriyor ({allow[0].src}->{allow[0].dst}:{allow[0].port})"))
        else:
            out.append(Finding(f.src, f.dst, f.port, f.count, "bilinmiyor", "politikada kural yok"))
    return out


def summary(findings: list[Finding]) -> dict:
    return {s: sum(1 for f in findings if f.state == s) for s in STATES}


def render_md(findings: list[Finding], policy_path: str, observed_path: str) -> str:
    s = summary(findings)
    stat = " · ".join(f"{k}: {v}" for k, v in s.items())
    lines = [
        "# Segmentasyon politika-akış raporu", "",
        f"- Politika: `{policy_path}` (sha256: `{sha256(policy_path)[:16]}…`)",
        f"- Gözlem: `{observed_path}` (sha256: `{sha256(observed_path)[:16]}…`)",
        f"- Üretim: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"- Özet: {stat}", "",
        "| Kaynak | Hedef | Port | Akış | Durum | Gerekçe |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings:
        lines.append(f"| {f.src} | {f.dst} | {f.port} | {f.count} | **{f.state}** | {f.reason} |")
    lines += ["", f"> {DISCLAIMER}", ""]
    return "\n".join(lines)


def write_reports(findings: list[Finding], policy_path: str, observed_path: str,
                  out_dir: str | Path) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md = out / "segmentation-report.md"
    md.write_text(render_md(findings, policy_path, observed_path), encoding="utf-8")
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy_sha256": sha256(policy_path),
        "observed_sha256": sha256(observed_path),
        "summary": summary(findings),
        "findings": [f.__dict__ for f in findings],
        "disclaimer": DISCLAIMER,
    }
    js = out / "segmentation-report.json"
    js.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    return md, js
