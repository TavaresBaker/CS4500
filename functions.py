from scapy.all import *
import ipaddress

## interface initialization
## This collects the users interface and makes sure they cant choose an arbitrary option and crash anything

def get_interface():
    interfaces = get_if_list()
    if not interfaces:
        raise RuntimeError("ERROR: NO AVAILABLE INTERFACES, TERMINATING PROGRAM")

    for number, interface in enumerate(interfaces, start=0):
        print(number, interface)
    print("\n")
    while True:
        try:
            interface_selection = int(input("\n\nSelect an interface (default = 1): ") or 1)
        except ValueError:
            print("ERROR: INVALID DATA TYPE")
            continue
        if 0 <= interface_selection < len(interfaces):
            selected_interface = interfaces[interface_selection]
            return selected_interface
        else:
            print("ERROR: OUT OF RANGE")


## SOURCE ADDRESS INITIALIZATION

def get_source_ip_address(interface):
    while True:
        spoof = input("Do you want to spoof (change) the source IP Address? (y/N): ").strip().lower() or "n"
        if spoof == 'y':
            source_ip_address = get_spoof_ip()
        elif spoof == 'n':
            source_ip_address = get_if_addr(interface)
        else:
            print("ERROR: INVALID INPUT PLEASE TRY AGAIN!")
            continue
        return source_ip_address

def get_spoof_ip():
    while True:
        try:
            spoof_ip_address = ipaddress.IPv4Address(input("Enter the spoofed (changed) IP Address (e.x 192.168.40.12):  ") or get_if_addr(interface))
        except ValueError:
            print("ERROR: WRONG DATA TYPE OR FORMAT")
            continue
        return spoof_ip_address


## DESTINATION ADDRESS INITIALIZATION
## these functions determine who or where you are sending traffic

def get_dest_ip_address():
    while True:
        try:
            ip_address = ipaddress.ip_address(input("Enter the destination IP Address (e.x - 192.168.40.12): "))
        except ValueError:
            print("ERROR: WRONG DATA TYPE OR FORMAT")
            continue
        return ip_address

def get_ip_network():
    while True:
        try:
            network = ipaddress.ip_network(input("Enter the CIDR form for the destination network (e.x - 192.168.1.0/24): "))
            hosts = list(network.hosts())
            return hosts
        except ValueError:
            print("ERROR: WRONG DATA TYPE OR FORMAT")
            continue


def get_ports():
    port_option = int(input("1) Port Range (e.x - 1-1024)\n2) Port (e.x - 53)\nSelection: "))
    if port_option == 1:
        while True:
            try:
                start_port = int(input("Start port (e.x - 1): "))
                end_port = int(input("Ending port (e.x - 1024): "))
            except ValueError:
                print("ERROR: INVALID DATA TYPE")
                continue
            if 1 <= start_port <= end_port <= 65535:
                return list(range(start_port, end_port +1))
            else:
                print("ERROR: OUT OF RANGE")
        port_range = list(range(start_port, end_port + 1))
        return port_range
    elif port_option == 2:
        port = int(input("Port (e.x - 53): "))
        return [port]
    else:
        print("ERROR: OUT OF RANGE")









# Ask the user for the ether type, used for packets and frames 

##
#def get_ether_type():
 #   print("1.) IPv4\n2.) IPv6\n3.) ARP\n4.) 802.1Q")
  #  ether_option = int(input("Select an option: "))
   # if ether_option == 1:
    #    ether_type = 0x0800
    #elif ether_option == 2:
     #   ether_type = 0x86DD
    #elif ether_option == 3:
     #   ether_type = 0x0806
    #elif ether_option == 4:
     #   ether_type = 0x8100
   # return ether_type
##
def get_payload():
    payload = input("Enter the contents of the payload (e.x - Hello World!): ")
    return payload





def integer_input_validation(prompt, minimum, maximum, default=None):
    while True:
        try:
            value = int(input(prompt) or default)
            if minimum <= value <= maximum:
                return value
        except (ValueError, TypeError):
            pass
        print("ERROR: INVALID INPUT")



def yes_no_validation(prompt, choices, default=None):
    while True:
        value = input(prompt).strip().lower() or default
        if value in choices:
            return value
        print("ERROR: INVALID INPUT")
