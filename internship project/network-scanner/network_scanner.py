import ipaddress
import socket
from datetime import datetime
from scapy.all import ARP, Ether, srp
from concurrent.futures import ThreadPoolExecutor, as_completed


def get_hostname(ip):
    """Return hostname for an IP, or 'Unknown' if not found."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror):
        return "Unknown"


def scan_single_ip(ip):
    """
    Scan ONE IP using ARP.
    If a device responds, return (ip, mac, hostname).
    If no response, return None.
    """
    try:
        arp_request = ARP(pdst=ip)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast / arp_request

        answered, _ = srp(packet, timeout=1, verbose=False)

        for _, received in answered:
            ip_addr = received.psrc
            mac_addr = received.hwsrc
            hostname = get_hostname(ip_addr)
            return (ip_addr, mac_addr, hostname)

    except Exception:
        # Ignore errors for individual IPs
        return None

    return None


def print_results(devices):
    """Pretty print the list of (ip, mac, hostname)."""
    if not devices:
        print("\nNo devices found.")
        return

    print("\nDevices found:\n")
    print(f"{'IP Address':15} {'MAC Address':20} {'Hostname'}")
    print("-" * 60)

    for ip_addr, mac_addr, hostname in devices:
        print(f"{ip_addr:15} {mac_addr:20} {hostname}")


def save_results_to_file(devices, cidr, filename="scan_results.txt"):
    """
    Save scan results to a text file in the current folder.
    """
    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(f"Network scan results for {cidr}\n")
            f.write(f"Scan time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total devices found: {len(devices)}\n\n")

            f.write(f"{'IP Address':15} {'MAC Address':20} {'Hostname'}\n")
            f.write("-" * 60 + "\n")

            if devices:
                for ip_addr, mac_addr, hostname in devices:
                    f.write(f"{ip_addr:15} {mac_addr:20} {hostname}\n")
            else:
                f.write("No devices found.\n")

        print(f"\nResults saved to '{filename}' in the current folder.")
    except Exception as e:
        print(f"\nCould not save results to file: {e}")


def main():
    cidr = input("Enter network in CIDR (e.g. 192.168.1.0/24): ")

    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        print("❌ Invalid CIDR format")
        return

    hosts = [str(ip) for ip in network.hosts()]

    print(f"\nStarting scan of {len(hosts)} IPs... This may take a while.\n")

    devices = []

    # Limit number of parallel scans so Windows/scapy don't get overloaded
    with ThreadPoolExecutor(max_workers=50) as executor:
        future_to_ip = {executor.submit(scan_single_ip, ip): ip for ip in hosts}

        for future in as_completed(future_to_ip):
            result = future.result()
            if result is not None:
                devices.append(result)

    # Sort devices by IP for nice output
    devices.sort(key=lambda x: x[0])

    print_results(devices)
    save_results_to_file(devices, cidr)


if __name__ == "__main__":
    main()
