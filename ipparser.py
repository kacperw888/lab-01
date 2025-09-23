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

import time
from collections import defaultdict

# Function to extract failed attempts and count them by IP
def count_failed_attempts():
    failed_counts = defaultdict(int)
    pattern = r"\d+\.\d+\.\d+\.\d+"
    with open(LOGFILE, 'r') as file:
        for line in file:
            if "Failed password" in line:
                found_ips = re.findall(pattern, line)
                for ip in found_ips:
                    failed_counts[ip] += 1
    return failed_counts

# Function to return top N IPs by failed attempts
def top_n(counts, n=5):
    return sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:n]

# Main script
start = time.time()  # Start timing the process

# Count the failed attempts by calling the function count_failed_attempts()
failed_counts = count_failed_attempts()

# Get the top 5 IPs by failed attempts by calling the function top_n()
top_ips = top_n(failed_counts, 5)

# Print the top 5 IPs 
print("Top 5 attacker IPs:")
for rank, (ip, count) in enumerate(top_ips, 1):
    print(f"{rank}. {ip} — {count}")

# Write the failed counts to a file
with open('failed_counts.txt', 'w') as output_file:
    output_file.write("ip,failed_count\n")  # Writing the header
    for ip, count in failed_counts.items():
        output_file.write(f"{ip},{count}\n")

# End timing
end = time.time()

# Print elapsed time
print("\nWrote failed_counts.txt")
print("Elapsed:", end - start, "seconds")

