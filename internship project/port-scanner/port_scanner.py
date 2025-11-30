import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

# Simple color codes (may or may not show colors in your terminal, but it's okay)
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"


def get_banner(sock):
    """
    Try to read a small banner from the service.
    If nothing is received, return an empty string.
    """
    try:
        sock.settimeout(1.0)
        data = sock.recv(1024)
        if not data:
            return ""
        return data.decode(errors="ignore").strip()
    except Exception:
        return ""


def scan_port(ip, port, timeout=1.0):
    """
    Scan ONE port on the given IP.
    If open, return (port, service, status, banner).
    If closed or error, return None.
    """
    try:
        # Create TCP socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))  # 0 = success, else error

            if result == 0:
                # Port is open
                # Try to guess service name
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "unknown"

                banner = get_banner(sock)
                return (port, service, "OPEN", banner)
    except Exception:
        # Ignore any error for this port
        pass

    return None


def print_results(results, host, ip):
    """Pretty-print the scan results."""
    print(f"\nScan results for {host} ({ip}):\n")

    if not results:
        print("No open ports found in this range.")
        return

    # Header
    print(f"{'PORT':<8} {'SERVICE':<12} {'STATUS':<8} {'BANNER'}")
    print("-" * 70)

    for port, service, status, banner in results:
        status_colored = f"{GREEN}{status}{RESET}" if status == "OPEN" else status
        banner_display = banner if banner else "-"
        print(f"{port:<8} {service:<12} {status_colored:<8} {banner_display}")


def scan_ports(host, start_port, end_port):
    """
    Resolve host to IP, then scan all ports in [start_port, end_port].
    Uses a thread pool for faster scanning.
    """
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"❌ Could not resolve host: {host}")
        return

    total_ports = end_port - start_port + 1
    print(f"\nScanning {host} ({ip}) from port {start_port} to {end_port}...")
    print(f"Total ports to scan: {total_ports}\n")

    open_ports = []
    scanned_count = 0

    # Limit number of parallel threads
    max_workers = min(100, total_ports)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {
            executor.submit(scan_port, ip, port): port
            for port in range(start_port, end_port + 1)
        }

        for future in as_completed(future_to_port):
            scanned_count += 1
            result = future.result()
            if result is not None:
                open_ports.append(result)

            # Simple progress display on the same line
            print(f"\rScanned {scanned_count}/{total_ports} ports", end="", flush=True)

    print()  # move to next line after progress
    # Sort results by port number
    open_ports.sort(key=lambda x: x[0])

    print_results(open_ports, host, ip)


def main():
    host = input("Enter target host (e.g. localhost or 127.0.0.1): ").strip()

    try:
        start_port = int(input("Enter start port (e.g. 1): ").strip())
        end_port = int(input("Enter end port (e.g. 1024): ").strip())
    except ValueError:
        print("❌ Ports must be numbers.")
        return

    if start_port < 1 or end_port > 65535 or start_port > end_port:
        print("❌ Invalid port range. Use values between 1 and 65535, and start <= end.")
        return

    scan_ports(host, start_port, end_port)


if __name__ == "__main__":
    main()
