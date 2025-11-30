from scapy.all import ARP, Ether, srp

def scan_one_ip(ip):
    arp_request = ARP(pdst=ip)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    print(f"Sending ARP request to {ip} ...")
    answered, unanswered = srp(packet, timeout=2, verbose=False)

    if answered:
        for sent, received in answered:
            print(f"✅ IP: {received.psrc}, MAC: {received.hwsrc}")
    else:
        print("No device responded.")

def main():
    ip = input("Enter a single IP to scan (e.g. 10.205.173.167): ")
    scan_one_ip(ip)

if __name__ == "__main__":
    main()
