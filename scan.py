from functions import *
from scapy.all import *
import ipaddress

def tcp_port_scan():
    interface = get_interface()
    source_ip_address = str(get_source_ip_address(interface))
    dest_ip_address = str(get_dest_ip_address())
    ports = get_ports()
    for port in ports:
        packet = IP(dst = dest_ip_address, src = source_ip_address)/TCP(dport = port, flags = "S")
        p = sr1(packet, timeout = 3, verbose=False)
        if p is not None:
            if p.haslayer(TCP):
                if p[TCP].flags == "SA":
                    print(f"Port {port} is open |Dest: {dest_ip_address}")
                elif p[TCP].flags == "RA":
                    print(f"Port {port} is closed on host: {dest_ip_address}")
            elif p.haslayer(ICMP):
                if p[ICMP].type == 3:
                    if p[ICMP].code in [0, 1, 2, 3, 9, 10, 13]:
                        print(f"Port {port} is filtered on host: {dest_ip_address}")


        else:
            print(f"Request Timed Out on host: {dest_ip_address} | port: {port}")


def network_tcp_scan():
    interface = get_interface()
    hosts = get_ip_network()
    source_ip_address = str(get_source_ip_address(interface))
    ports = get_ports()

    for host in hosts:
        dest_ip_address = str(host)
        for port in ports:
            packet = IP(dst = dest_ip_address, src = source_ip_address)/TCP(dport = port, flags = "S")
            p = sr1(packet, timeout = 3, verbose=False)
            if p is not None:
                if p.haslayer(TCP):
                    if p[TCP].flags == "SA":
                        print(f"Port {port} is open |Dest: {dest_ip_address}")
                    elif p[TCP].flags == "RA":
                        print(f"Port {port} is closed on host: {dest_ip_address}")
                elif p.haslayer(ICMP):
                    if p[ICMP].type == 3:
                        if p[ICMP].code in [0, 1, 2, 3, 9, 10, 13]:
                            print(f"Port {port} is filtered on host: {dest_ip_address}")


            else:
                print(f"Request Timed Out on host: {dest_ip_address} | port: {port}")

def scan():
    print("________________________")
    print("|     Scan Utility     |")
    print("|----------------------|")
    print("| TCP HOST SCAN - 1    |\n| TCP NETWORK SCAN - 2 |")
    print("|----------------------|")
    scan_option = int(input("Select an option: "))


    if scan_option == 1:
        tcp_port_scan()
    elif scan_option == 2:
        network_tcp_scan()

