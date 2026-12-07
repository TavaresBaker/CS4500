from functions import *
from scapy.all import *
import ipaddress

def frame():
    ether_type = 0x0806

    if ether_type == 0x0806:
        craft_arp()
        return
    interface = get_interface()
    source_mac = get_source_mac_address(interface)
    dest_mac = get_dest_mac_address()
    frame = Ether(src=source_mac, dst = dest_mac, type = ether_type)
    inner_type = None


def craft_arp():
    print("WARNING: ARP REQUESTS DO NOT TRAVERSE NETWORKS OR VLANS. FRAMES MUST BE SENT ON THE SAME LAYER 2 NETWORK THE HOST IS IN.")
    arp_operation = int(input("1.) ARP Request\n2.) ARP Reply\n"))
    vlan_option = input("Would you like to use vlans (y/N)? ").strip().lower() or "n"

    if vlan_option == "y":
       vlan_id = get_vlan_id()
    elif vlan_option == "n":
        vlan_id = None

    if arp_operation == 1:
        dest_mac = "ff:ff:ff:ff:ff:ff"
        target_mac = "00:00:00:00:00:00"
    elif arp_operation == 2:
        dest_mac = get_dest_mac_address()
        target_mac = dest_mac


    interface = get_interface()
    source_mac = get_source_mac_address(interface)
    source_ip_address = str(get_source_ip_address(interface))
    dest_ip_address = str(get_dest_ip_address())
    frame = Ether(src=source_mac, dst=dest_mac)
    if vlan_id is not None:
        frame = frame / Dot1Q(vlan=vlan_id)
    frame = frame / ARP(op=arp_operation, hwsrc=source_mac, hwdst=target_mac, psrc=source_ip_address, pdst=dest_ip_address)
    frame.show()

    if arp_operation == 1:
        response = srp1(frame, iface=interface, timeout=3)
        if response is not None:
            print(f"Target IP: {response[ARP].psrc} | Target MAC Address: {response[ARP].hwsrc}")
        else:
            print("Request Timed Out")
    elif arp_operation == 2:
        sendp(frame, iface=interface)

def get_dest_mac_address():
    mac_address = input("Enter a destination MAC Address (e.x - a1:b2:c3:d4:55:f6): ")
    return mac_address
def get_source_mac_address(interface):
    spoof = input("Do you want to spoof (change) the source MAC Address? (y/N): ") or "n"
    if spoof == 'y':
        spoof_mac = get_spoof_mac()
        source_mac_address = spoof_mac

    else:
        source_mac_address = get_if_hwaddr(interface)
    return source_mac_address

def get_spoof_mac():
    spoof_mac_address = input("Enter the spoofed (changed) MAC Address (e.x - a1:b2:c3:d4:55:f6): ")
    return spoof_mac_address


#allows the user to alter the vlan id field in the frame
def get_vlan_id():
    vlan_id = int(input("Enter VLAN ID (range - 1-4094): "))
    return vlan_id

