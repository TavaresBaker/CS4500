from functions import *
from scapy.all import *



############# This section is for the ping functions
def host_ping():
    interface = get_interface()
    source_ip_address = str(get_source_ip_address(interface))
    dest_ip_address = get_dest_ip_address()

    while True:
        try:
            packet_count = int(input("How many packets do you want to send: ") or 4)
            print("______________________________________________________")
        except ValueError:
            print("ERROR: INVALID INPUT")
            continue


        if 1<= packet_count <= 50:
            break
        else:
            print("ERROR INVALID INPUT")


    for i in range(packet_count):
        packet = IP(dst = str(dest_ip_address), src = source_ip_address)/ICMP(seq=i)
        if dest_ip_address.is_loopback:
            sock = L3RawSocket()
            p = sock.sr1(packet, timeout=3, verbose =0)
            sock.close()
        else:
             p = sr1(packet, timeout = 3, verbose = 0)
        if p is not None and p.haslayer(ICMP) and p[ICMP].type == 0:
            rtt = (p.time - packet.sent_time) * 1000

            print(f"Reply from {p[IP].src} | "
                     f"TTL={p[IP].ttl} | "
                     f"Time={rtt:.2f}ms | "
                     f"Seq={p[ICMP].seq}")

        else:
            print(f"Request Timed Out on host {dest_ip_address}")
    print("\n")

def network_ping():
    interface = get_interface()
    source_ip_address = str(get_source_ip_address(interface))
    hosts = get_ip_network()
    while True:
        try:
            packet_count = int(input("How many packets do you want to send: ") or 4)
            print("________________________________________________________")
        except ValueError:
            print("ERROR: INVALID INPUT")
            continue


        if 1<= packet_count <= 50:
            break
        else:
            print("ERROR INVALID INPUT")

    for host in hosts:
        for i in range(packet_count):

            dest_ip_address = host
            packet = IP(dst = str(dest_ip_address), src = source_ip_address)/ICMP(seq=i)
            if dest_ip_address.is_loopback:
                sock = L3RawSocket()
                p = sock.sr1(packet, timeout=3, verbose =0)
                sock.close()
            else:
                p = sr1(packet, timeout = 3, verbose = 0)
            if p is not None and p.haslayer(ICMP) and p[ICMP].type == 0:
                rtt = (p.time - packet.sent_time) * 1000

                print(f"Reply from {p[IP].src} | "
                    f"TTL={p[IP].ttl} | "
                    f"Time={rtt:.2f}ms | "
                    f"Seq={p[ICMP].seq}")
            else:
                print(f"Request times out on host {dest_ip_address}")
        print("________________________________________________________")




def ping():
    print("______________________")
    print("|    Ping Utility    |")
    print("|--------------------|")
    print("| 1 | Ping a host    |\n| 2 | Ping a network |")
    print("|--------------------|\n")


    while True:
        try:
            ping_option = int(input("Select an option: "))
            print("--------------------")
        except ValueError:
            print("ERROR: INVALID INPUT")
            continue
        if 1 <= ping_option <= 2:
            break
        else:
            print("ERROR INVALID INPUT")





    if ping_option == 1:
        host_ping()
    elif ping_option == 2:
        network_ping()
    else:
        print("INVALID INPUT")
