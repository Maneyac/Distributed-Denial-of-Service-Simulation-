import random
import time
from packet import Packet
from firewall import StatefulFirewall as firewall  # Your working import

# ANSI Colors
RED = "\033[91m"
GREEN = "\033[92m"
BLUE = "\033[94m"
RESET = "\033[0m"

def start_simulation(fw, num_packets=50):
    print("\n--- STARTING SIMULATION ({} Packets) ---".format(num_packets))
    print(f"{'RESULT':<10} | {'SOURCE IP':<15} | {'DST PORT':<8} | {'PROTO':<6} | RULE MATCHED")
    print("-" * 80)
    
    allowed = 0
    for _ in range(num_packets):
        pkt = Packet.generate_random()
        
        decision, rule = fw.inspect_packet(pkt)
        color = GREEN if decision == "allow" else RED
        
        print(f"{color}{decision.upper():<10}{RESET} | {pkt.source_ip:<15} | {pkt.dest_port:<8} | {pkt.protocol:<6} | {rule}")
        
        if decision == "allow":
            allowed += 1
    
    print("-" * 80)
    print(f"Simulation Complete.")
    print(f"Allowed: {allowed}")
    print(f"Blocked: {num_packets - allowed}")

if __name__ == "__main__":
    print("🛡️ STATEFUL FIREWALL + DDOS DEFENSE")
    fw = firewall("rules.conf")  # ✅ FIXED: lowercase 'firewall' matches import
    start_simulation(fw, num_packets=50)
