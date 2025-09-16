import re
ips = []
pattern = r"\d+\.\d+\.\d+\.\d+"
with open('auth.log', 'r') as auth_log:
    for line in auth_log:
        found_ips = re.findall(pattern, line)
        for ip in found_ips:
            ips.append(ip)
print(ips)

unique_ips = set(ips)

# Print each unique IP
print("Unique IPs:")
for ip in unique_ips:
    print(ip)

with open('unique_ips.txt', 'w') as dst:
    for ip in unique_ips:
        dst.write(ip + '\n')