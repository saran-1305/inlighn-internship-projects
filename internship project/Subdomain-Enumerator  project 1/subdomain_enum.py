import requests
import threading

domain = "youtube.com"   # change this to your target domain later
discovered_subdomains = []
lock = threading.Lock()

def check_subdomain(subdomain):
    url = f"http://{subdomain}.{domain}"
    try:
        r = requests.get(url, timeout=3)
        with lock:
            print("[+] Found:", url)
            discovered_subdomains.append(url)
    except requests.ConnectionError:
        pass
    except requests.Timeout:
        pass
    except requests.exceptions.InvalidURL:
        pass

with open("subdomains.txt") as file:
    subdomains = [line.strip() for line in file if line.strip()]


threads = []
for sub in subdomains:
    t = threading.Thread(target=check_subdomain, args=(sub,))
    t.start()
    threads.append(t)

for t in threads:
    t.join()

with open("discovered_subdomains.txt", "w") as f:
    for url in discovered_subdomains:
        f.write(url + "\n")

print("\nDone! Saved in discovered_subdomains.txt")
