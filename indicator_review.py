"""Offline review of synthetic indicators. No lookups or enforcement."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import sys

DOC_NETS = tuple(map(ipaddress.ip_network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
)))
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})")


def timestamp(value, field):
    if not isinstance(value, str) or not STAMP.fullmatch(value) or value.endswith("-00:00"):
        raise ValueError(f"{field} must be a timestamp with a known UTC offset")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def ident(kind, raw):
    if not isinstance(raw, str):
        raise ValueError("value must be a string")
    if kind == "domain":
        domain = raw.lower().removesuffix(".")
        if len(domain) <= 253 and domain.endswith(".example") and all(
            LABEL.fullmatch(label) for label in domain.split(".")
        ):
            return kind, domain
    elif kind == "ip":
        addr = ipaddress.ip_address(raw)
        if "%" not in raw and any(addr in block for block in DOC_NETS):
            return kind, str(addr)
    elif kind == "sha256":
        if re.fullmatch(r"[0-9a-fA-F]{64}", raw):
            return kind, raw.lower()
    else:
        raise ValueError("kind must be domain, ip, or sha256")
    raise ValueError("value must be a synthetic .example domain, documentation IP, or SHA-256")


def fields(obj, names):
    if not isinstance(obj, dict) or set(obj) != set(names.split()):
        raise ValueError(f"expected exactly these fields: {names}")


def identifier(value, field):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value):
        raise ValueError(f"{field} must be a short identifier")
    return value


def rows(value, field):
    if not isinstance(value, list):
        raise ValueError(f"{field} must be an array")
    return value


def load_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def build_report(data, as_of):
    fields(data, "observations allowlist")
    evidence = defaultdict(list)
    seen = set()
    for idx, row in enumerate(rows(data["observations"], "observations"), start=1):
        try:
            fields(row, "id kind value source confidence observed_at expires_at")
            obs_id = identifier(row["id"], "id")
            if obs_id in seen:
                raise ValueError(f"duplicate observation id: {obs_id}")
            seen.add(obs_id)
            start = timestamp(row["observed_at"], "observed_at")
            end = timestamp(row["expires_at"], "expires_at")
            if end <= start:
                raise ValueError("expires_at must follow observed_at")
            score = row["confidence"]
            if type(score) is not int or not 0 <= score <= 100:
                raise ValueError("confidence must be an integer between 0 and 100")
            key = ident(row["kind"], row["value"])
            source = identifier(row["source"], "source")
            state = "future" if as_of < start else "expired" if as_of >= end else "active"
            evidence[key].append((obs_id, source, score, state))
        except (ValueError, OverflowError) as exc:
            raise ValueError(f"observation {idx}: {exc}") from exc

    allowed = {}
    for idx, row in enumerate(rows(data["allowlist"], "allowlist"), start=1):
        try:
            fields(row, "kind value reason approved_at expires_at")
            key = ident(row["kind"], row["value"])
            if key in allowed:
                raise ValueError("duplicate normalized allowlist value")
            reason = row["reason"]
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 160:
                raise ValueError("reason must be a nonempty label, at most 160 characters")
            start = timestamp(row["approved_at"], "approved_at")
            end = timestamp(row["expires_at"], "expires_at")
            if end <= start:
                raise ValueError("expires_at must follow approved_at")
            allowed[key] = (start, end, reason)
        except (ValueError, OverflowError) as exc:
            raise ValueError(f"allowlist row {idx}: {exc}") from exc

    result = []
    counts = dict.fromkeys(("allowlist_conflict", "prioritize", "review", "inactive"), 0)
    for (kind, value), group in sorted(evidence.items()):
        allowance = allowed.get((kind, value))
        approved = allowance is not None and allowance[0] <= as_of < allowance[1]
        active = [item for item in group if item[3] == "active"]
        sources = sorted({item[1] for item in active})
        max_score = max((item[2] for item in active), default=None)
        if not active:
            status = "inactive"
        elif approved:
            status = "allowlist_conflict"
        elif len(sources) >= 2 and max_score >= 80:
            status = "prioritize"
        else:
            status = "review"
        counts[status] += 1
        result.append({
            "kind": kind, "value": value, "status": status,
            "active_sources": sources, "max_active_confidence": max_score,
            "allowlist_reason": allowance[2] if approved else None,
            "observations": [
                {"id": obs_id, "source": source, "confidence": score, "state": state}
                for obs_id, source, score, state in sorted(group)
            ],
        })
    return {
        "as_of": as_of.isoformat().replace("+00:00", "Z"),
        "counts": counts,
        "indicators": result,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="explicit local JSON fixture")
    parser.add_argument("--as-of", required=True, help="timestamp with UTC offset")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    try:
        as_of = timestamp(args.as_of, "--as-of")
        with args.input.open(encoding="utf-8") as fh:
            data = json.load(fh, object_pairs_hook=load_pairs)
        report = build_report(data, as_of)
    except (OSError, ValueError, OverflowError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"Review as of {report['as_of']}")
        print(" | ".join(f"{key}={count}" for key, count in report["counts"].items()))
        for row in report["indicators"]:
            sources = ", ".join(row["active_sources"]) or "-"
            reason = f"; exception: {row['allowlist_reason']}" if row["allowlist_reason"] else ""
            print(f"{row['status']:<18} {row['kind']} {row['value']} [{sources}]{reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
