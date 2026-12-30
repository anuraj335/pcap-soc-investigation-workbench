"""Generate a benign synthetic PCAP for app demonstrations. No live traffic is sent."""
from pathlib import Path
from scapy.all import DNS, DNSQR, Ether, IP, UDP, TCP, wrpcap

OUTPUT = Path(__file__).resolve().parents[1] / "data" / "demo.pcap"
BASE = 1_735_689_600
packets = []

# Synthetic DNS lookups and ordinary TCP handshakes between documentation-range IPs.
for index, domain in enumerate([
    "portal.example.test", "updates.example.test", "docs.example.test",
    "portal.example.test", "portal.example.test", "portal.example.test",
    "updates.example.test", "portal.example.test", "cdn.example.test",
]):
    packets.append(Ether()/IP(src="192.0.2.10", dst="198.51.100.53")/
                   UDP(sport=53000 + index, dport=53)/DNS(rd=1, qd=DNSQR(qname=domain)))
    packets[-1].time = BASE + index * 3

for index, port in enumerate([443, 443, 80, 443, 8443, 443, 80, 443, 443, 8080, 443, 443,
                              443, 80, 443, 443, 443, 8443, 443, 443, 80, 443]):
    packet = (Ether()/IP(src="192.0.2.10", dst="198.51.100.20")/
              TCP(sport=41000 + index, dport=port, flags="S"))
    packet.time = BASE + 40 + index * 2
    packets.append(packet)

for index in range(3):
    packet = (Ether()/IP(src="192.0.2.20", dst="198.51.100.20")/
              TCP(sport=42000 + index, dport=443, flags="S"))
    packet.time = BASE + 100 + index * 5
    packets.append(packet)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
wrpcap(str(OUTPUT), packets)
print(f"Wrote {len(packets)} synthetic packets to {OUTPUT}")
