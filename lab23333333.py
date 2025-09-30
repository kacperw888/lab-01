import json
from collections import defaultdict
from datetime import datetime, timedelta

LOGFILE = "sample_auth_small.log"

def parse_auth_line(line):
    parts = line.split()
    ts_str = " ".join(parts[0:3])
    try:
        ts = datetime.strptime(f"2025 {ts_str}", "%Y %b %d %H:%M:%S")
    except Exception:
        print("Failed to parse timestamp:", ts_str)
        print("Line:", line)
        ts = None
    ip = None
    event_type = "other"
    if "Failed password" in line:
        event_type = "failed"
    elif "Accepted password" in line or "Accepted publickey" in line:
        event_type = "accepted"
    if " from " in line:
        try:
            idx = parts.index("from")
            ip = parts[idx+1]
        except (ValueError, IndexError):
            ip = None
    return ts, ip, event_type

if __name__ == "__main__":
    per_ip_timestamps = defaultdict(list)
    with open(LOGFILE) as f:
        for line in f:
            ts, ip, event = parse_auth_line(line)
            if ts and ip and event == "failed":
                per_ip_timestamps[ip].append(ts)

    # Task 1: Sort timestamps for each IP
    for ip in per_ip_timestamps:
        per_ip_timestamps[ip].sort()

    # Print the parsed timestamps (optional)
    print("Parsed timestamps per IP:")
    print("{")
    for ip, times in per_ip_timestamps.items():
        print(f'  "{ip}": [')
        for t in times:
            print(f'      "{t.strftime("%Y %b %d %H:%M:%S")}",')
        print("  ],")
    print("}")

    # Task 2: Detect brute-force bursts with sliding window
    incidents = []
    window = timedelta(minutes=10)
    for ip, times in per_ip_timestamps.items():
        n = len(times)
        i = 0
        while i < n:
            j = i
            while j + 1 < n and (times[j+1] - times[i]) <= window:
                j += 1
            count = j - i + 1
            if count >= 5:
                incidents.append({
                    "ip": ip,
                    "count": count,
                    "first": times[i].isoformat(),
                    "last": times[j].isoformat()
                })
                # advance i past this cluster to avoid duplicate overlapping reports:
                i = j + 1
            else:
                i += 1

    print(f"\nDetected {len(incidents)} brute-force incidents")
    for incident in incidents[:5]:
        print(incident)