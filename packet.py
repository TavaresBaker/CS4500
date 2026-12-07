from functions import *
from scapy.all import *
import ipaddress

def get_IPv4_fields(interface):
    while True:
        try:
            source_ip_address = str(get_source_ip_address(interface))
            dest_ip_address = str(get_dest_ip_address())
            ttl = integer_input_validation("Enter the TTL: ", 1, 255, 64)
            packet_id = integer_input_validation("Enter the packet ID: ", 0, 65535, 1)




            ipv4_flags = integer_input_validation("Select a flag(0 - none, 1 - MF, 2 - DF, 3 - DF + MF, 4 - reserved, 5 - Reserved + MF, 6 - Reserved + DF, 7 - All Flags)\nOption: ", 0, 7, 0)




            frag = integer_input_validation("Enter Fragmentation: ", 0, 8191, 0)
            tos = integer_input_validation("Enter the TOS: ", 0, 255, 0)
## proto can use 0 for default value because it can infer the proto when the packet is encapsulated
## add disclaimer here so people know that
            proto = integer_input_validation("Enter the Proto: ", 0, 255, 0)
            fields = {
                "src": source_ip_address,
                "dst": dest_ip_address,
                "ttl": ttl,
                "id": packet_id,
                "flags": ipv4_flags,
                "frag": frag,
                "tos": tos,
            }
            if proto != 0:
                fields["proto"] = proto

            return interface, fields
        except ValueError:
            print("ERROR: INVALID INPUT")
            continue


#converts the user input into the actual ipv4 packet so its all nice and neat
def craft_ipv4(interface):
    interface, fields = get_IPv4_fields(interface)
    packet = IP(**fields)
    packet.show()
    return packet




def send_packet(packet):
    answered, unanswered = sr(packet, timeout = 3)
    for sent, received in answered:
        received.show()
    if not answered:
        print("Timed out")



def get_tcp_fields():
    source_port = integer_input_validation("Enter a source port (e.x - 80): ", 0, 65535, 80)
    dest_port = integer_input_validation("Enter a destination port (e.x - 8443): ", 0, 65535, 80)
    sequence_number = integer_input_validation("Enter a sequence number (e.x - 1): ", 0, 4294967295, 0)
    ack_number = integer_input_validation("Enter an acknowledgement number (e.x - 2): ", 0, 4294967295, 0)
    reserved_bits = integer_input_validation("Enter reserved bits: ", 0, 7, 0)
    while True:
        tcp_flags = input("Enter TCP flags: ") or "S"
        if all(flag in "FSRPAUECN" for flag in tcp_flags):
            break
        else:
            print("ERROR: INVALID TCP FLAGS")

    receive_window = integer_input_validation("Enter the receive window: ", 0, 65535, 8192)
    urgent_pointer = integer_input_validation("Enter an urgent pointer: ", 0, 65535, 0)
    return {
        "sport": source_port,
        "dport": dest_port,
        "seq": sequence_number,
        "ack": ack_number,
        "reserved": reserved_bits,
        "flags": tcp_flags,
        "window": receive_window,
        "urgptr": urgent_pointer
    }



def craft_tcp(packet):
    tcp_fields = get_tcp_fields()
    packet = packet / TCP(**tcp_fields)
    return packet


def get_udp_fields():
    source_port = integer_input_validation("What is the source port? ", 0, 65535, 53)
    dest_port = integer_input_validation("What is the destination port? ", 0, 65535, 53)
    return {
        "sport": source_port,
        "dport": dest_port
    }

def craft_udp(packet):
    udp_fields = get_udp_fields()
    packet = packet / UDP(**udp_fields)
    return packet

def get_icmp_fields():
    icmp_message_type = integer_input_validation("What is the message type? ", 0, 255, 8)
    icmp_code = integer_input_validation("What is the message subtype? ", 0, 255, 0)
    icmp_id = integer_input_validation("What is the identifier? ", 0, 65535, 0)
    icmp_sequence_number = integer_input_validation("What is the sequence number? ", 0, 65535, 0)
    return {
        "type": icmp_message_type,
        "code": icmp_code,
        "id": icmp_id,
        "seq": icmp_sequence_number
    }
def craft_icmp(packet):
    icmp_fields = get_icmp_fields()
    packet = packet / ICMP(**icmp_fields)
    return packet
def get_dns_fields():
    transaction_id = integer_input_validation("what is the transaction id? ", 0, 65535, 0)
    dns_query = integer_input_validation("What is the query? ", 0, 1, 0)
    operation_type = integer_input_validation("what is the operation type? ", 0, 15, 0)
    recursion_desired = integer_input_validation("recursion? ", 0, 1, 1)
    response_code = integer_input_validation("What is the response code? ", 0, 15, 0)
    domain_name = input("What is the domain name? ") or "example.com"
    record_type = input("Enter record type (default=A): ").strip().upper() or "A"
    query_class = input("Enter query class (default=IN): ").strip().upper() or "IN"




    return {
        "id": transaction_id,
        "qr": dns_query,
        "opcode": operation_type,
        "rd": recursion_desired,
        "rcode": response_code,
        "qd": DNSQR(
            qname=domain_name,
            qtype=record_type,
            qclass=query_class
        )
    }
def craft_dns(packet):
    dns_fields = get_dns_fields()
    packet = packet / DNS(**dns_fields)
    return packet
def append_payload(packet):
    payload = get_payload()
    packet = packet / Raw(load=payload.encode())
    return packet





def craft_packet():
    interface = get_interface()
    packet = craft_ipv4(interface)

    protocol_option = int(input("Which protocol do you want to use (1 - tcp, 2 - udp, 3 - icmp, 4 - raw payload): "))
    if protocol_option == 1:
        packet = craft_tcp(packet)
    elif protocol_option == 2:
        packet = craft_udp(packet)
        dns_option = yes_no_validation("do you want to attach dns to udp? (y/N): ", ["y", "n"], "n")
        if dns_option == "y":
            packet = craft_dns(packet)

    elif protocol_option == 3:
        packet = craft_icmp(packet)



    payload_option = yes_no_validation("Do you want to attach a payload? ", ["y", "n"], "n")
    if payload_option == "y":
        packet = append_payload(packet)
    send_packet(packet)
