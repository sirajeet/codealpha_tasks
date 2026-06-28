from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_callback(packet):
    # Check if the packet has an IP layer
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto
        
        # Determine the protocol name
        proto_name = "Other"
        if packet.haslayer(TCP):
            proto_name = "TCP"
        elif packet.haslayer(UDP):
            proto_name = "UDP"
        elif packet.haslayer(ICMP):
            proto_name = "ICMP"
            
        print(f"\n[+] New Packet: {src_ip} -> {dst_ip} | Protocol: {proto_name}")
        
        # Display payload data if it exists
        if packet.haslayer(TCP) or packet.haslayer(UDP):
            payload = bytes(packet[IP].payload)
            if payload:
                # Print a snippet of the payload (cleaned up for readability)
                print(f"    Payload Snippet: {payload[:50]}")

def main():
    print("=== Starting Basic Network Sniffer ===")
    print("Press Ctrl+C to stop capturing.")
    
    # sniff() continuously captures packets. 
    # prn specifies the callback function to run on each packet.
    # store=0 ensures packets aren't kept in memory, preventing RAM bloat.
    sniff(prn=packet_callback, store=0)

if __name__ == "__main__":
    main()
