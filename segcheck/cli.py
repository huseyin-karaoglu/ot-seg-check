"""segcheck CLI: politika + gözlem → üç durumlu rapor."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import check, load_observed, parse_policy, summary, write_reports


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="segcheck",
                                 description="OT/IT segmentasyon politika-akış denetimi")
    ap.add_argument("--policy", required=True, help="zone + allow/deny tanımı (yaml/json)")
    ap.add_argument("--observed", required=True, help="gözlenen akış CSV: src,dst,port,count,source")
    ap.add_argument("--out", default="out")
    ap.add_argument("--fail-on-unknown", action="store_true",
                    help="bilinmiyor durumu da hata sayılsın (varsayılan: yalnız uygunsuz)")
    a = ap.parse_args(argv)

    try:
        policy = parse_policy(a.policy)
        flows = load_observed(a.observed)
    except (OSError, KeyError, ValueError) as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return 2
    if not policy.get("rules"):
        print("hata: politikada kural yok", file=sys.stderr)
        return 2

    findings = check(policy, flows)
    md, js = write_reports(findings, a.policy, a.observed, a.out)
    s = summary(findings)
    print(f"kanit {s['kanit']} · bilinmiyor {s['bilinmiyor']} · uygunsuz {s['uygunsuz']}")
    print(f"rapor: {md}\njson:  {js}")
    for f in findings:
        if f.state == "uygunsuz":
            print(f"  UYGUNSUZ: {f.src} -> {f.dst}:{f.port} ({f.count} akış) — {f.reason}", file=sys.stderr)
    if s["uygunsuz"]:
        return 1
    if a.fail_on_unknown and s["bilinmiyor"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
