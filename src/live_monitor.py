"""Bounded, read-only polling of local synthetic access logs."""
import argparse
import json
import time
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from src.analyzer import parse_log_line, detect_suspicious_ips

MAX_BYTES = 1_048_576
MAX_EVENTS = 10_000


def sample(path: Path, *, now: datetime, max_bytes: int = MAX_BYTES,
           max_events: int = MAX_EVENTS) -> dict:
    """Read a bounded snapshot; an incomplete final record waits for next poll."""
    if max_bytes < 1 or max_events < 1:
        raise ValueError("Limits must be positive")
    with path.open("rb") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("Input exceeds configured byte limit")
    complete = data.split(b"\n")[:-1]
    if len(complete) > max_events:
        raise ValueError("Input exceeds configured record limit")
    events = []
    invalid = 0
    cutoff = now - timedelta(minutes=5)
    for raw in complete:
        if not raw.strip():
            continue
        try:
            parsed = parse_log_line(raw.decode("utf-8"))
        except UnicodeDecodeError:
            parsed = None
        if parsed is None:
            invalid += 1
        elif cutoff <= parsed[0] <= now:
            events.append(parsed)
    alerts = sorted(detect_suspicious_ips(events))
    return {
        "window_minutes": 5,
        "events_in_window": len(events),
        "failed": sum(event[2] == "FAILED" for event in events),
        "invalid_records": invalid,
        "suspicious_ips": alerts,
        "alert_count": len(alerts),
    }


def demo() -> list[dict]:
    """Append invented events to a temporary file; no real traffic is generated."""
    now = datetime.now().replace(microsecond=0)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.log"
        path.write_text("", encoding="utf-8")
        results = [sample(path, now=now)]
        with path.open("a", encoding="utf-8") as stream:
            for i in range(5):
                stamp = now - timedelta(seconds=10 - i)
                stream.write(f"{stamp:%Y-%m-%d %H:%M:%S} | 192.0.2.10 | FAILED\n")
        results.append(sample(path, now=now))
        with path.open("a", encoding="utf-8") as stream:
            stream.write("invalid synthetic entry\n")
        results.append(sample(path, now=now))
        return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--demo", action="store_true")
    group.add_argument("--watch", type=Path)
    parser.add_argument("--interval", type=float, default=2)
    parser.add_argument("--samples", type=int, default=0, help="0 = until interrupted")
    args = parser.parse_args()
    if args.interval <= 0 or args.samples < 0:
        parser.error("Invalid interval or sample count")
    if args.demo:
        print(json.dumps(demo(), indent=2))
        return
    count = 0
    try:
        while args.samples == 0 or count < args.samples:
            try:
                result = sample(args.watch, now=datetime.now())
            except (OSError, ValueError) as exc:
                result = {"error": str(exc)}
            print(json.dumps(result), flush=True)
            count += 1
            if args.samples == 0 or count < args.samples:
                time.sleep(args.interval)
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
