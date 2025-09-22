# ip parser
import re

LOGFILE = "sample_auth_small.log"  # change filename if needed

def ip_parser():
    pattern = r"\d+\.\d+\.\d+\.\d+"
    ips = []
    linesread = 0

    with open(LOGFILE, "r") as f:
        for line in f:
            linesread += 1
            found_ips = re.findall(pattern, line)
            for ip in found_ips:
                ips.append(ip)

    unique_ips = set(ips)
        
    print(f"Lines read: {linesread}")        
    print(f"Unique IPs: {len(unique_ips)}")
    print(f"first 10 unique IPs: {list(unique_ips)[:10]}")

    from collections import defaultdict

    counts = defaultdict(int)  # Create a dictionary to keep track of IPs

    with open(LOGFILE) as f:
        for line in f:
            if "Failed password" in line or "Invalid user" in line:
                found_ips = re.findall(pattern, line)
                for ip in found_ips:
                    counts[ip] += 1
    print("IP counts for failed/invalid logins:")
    for ip, count in counts.items():
        print(f"{ip}: {count}")

ip_parser()
