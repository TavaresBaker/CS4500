from functions import *
from ping import *
from scan import *
from frame import *
from packet import *

def cli():
# Static text to inform the user of their immediate choices
# User input to get choose a general operation
    while True:
        try:
            print("___________________________________")
            print("| Firewall Policy Validation Tool |")
            print("|---------------------------------|")
            print("| 0 | Exit                        |")
            print("| 1 | Ping Check                  |")
            print("| 2 | Port Scan                   |")
            print("| 3 | Frame Generation (Layer 2)  |")
            print("| 4 | Packet Generation (Layer 3) |")
            print("|---------------------------------|\n")
            menu_option = int(input("Select an option: "))
            print("--------------------")
            print("\n")
        except ValueError:
            print("ERROR: INVALID INPUT")
            continue


        if menu_option == 1:
            ping()
        elif menu_option == 2:
            scan()
        elif menu_option == 3:
            frame()
        elif menu_option == 4:
            craft_packet()
        elif menu_option == 0:
            break
        else:
            print("ERROR INVALID INPUT")

cli()
