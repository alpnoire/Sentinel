"""Run the Sentinel X passive host network sensor on Windows/Linux."""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

from dotenv import load_dotenv

from sensor.collector import SENSOR_VERSION, collect_connections
from sensor.transport import EventTransport

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def parse_args():
    parser = argparse.ArgumentParser(description="Sentinel X passive network sensor")
    parser.add_argument("--interval", type=float, default=3.0, help="poll interval in seconds (minimum 1)")
    parser.add_argument("--once", action="store_true", help="collect one snapshot and exit")
    parser.add_argument("--no-send", action="store_true", help="print events without sending them")
    parser.add_argument("--api-url", default=os.getenv("SENTINEL_API_URL", "http://127.0.0.1:8000"))
    return parser.parse_args()


def main():
    load_dotenv(PROJECT_ROOT / ".env")
    args = parse_args()
    if args.interval < 1:
        raise SystemExit("--interval must be at least 1 second")
    api_key = os.getenv("SENTINEL_INGEST_API_KEY", "")
    if not args.no_send and not api_key:
        raise SystemExit("SENTINEL_INGEST_API_KEY is missing from the project .env file")

    spool = PROJECT_ROOT / "sensor" / "data" / "pending_events.jsonl"
    transport = EventTransport(args.api_url, api_key, spool) if not args.no_send else None
    previous = set()
    print(f"Sentinel X Host Sensor {SENSOR_VERSION} | signed passive monitoring | Ctrl+C to stop")

    try:
        while True:
            if transport:
                recovered = transport.flush()
                if recovered:
                    print(f"[replayed] Delivered {recovered} queued event(s).")
            try:
                current = collect_connections()
                active = {item.key for item in current}
                new_items = [item for item in current if item.key not in previous]
                for item in new_items:
                    metadata = item.event["event_metadata"]
                    label = f"{metadata.get('process_name') or 'unknown'} -> {item.event['destination_ip']}:{metadata['destination_port']}"
                    if args.no_send:
                        print(f"[observed] {label}")
                    else:
                        result = transport.send(item.event)
                        if result == "sent":
                            print(f"[sent] {label}")
                        elif result == "retry":
                            print(f"[queued] API unavailable; saved {label}")
                        else:
                            print(f"[rejected] API refused {label}; inspect API response and credentials.")
                previous = active
                if args.once:
                    print(f"Snapshot complete: {len(current)} visible connection(s), {len(new_items)} new event(s).")
                    break
            except RuntimeError as exc:
                print(f"[sensor] {exc}")
                if args.once:
                    raise SystemExit(2)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nSensor stopped cleanly.")


if __name__ == "__main__":
    main()
