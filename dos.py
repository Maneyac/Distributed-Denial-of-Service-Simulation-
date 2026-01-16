import threading
import random
import time
from packet import Packet

class DDoSSimulator:
    def __init__(self, target_ip="192.168.1.1"):
        self.target_ip = target_ip
        self.stats = {"total": 0}

    def syn_flood(self):
        while True:
            src_ip = f"203.0.113.{random.randint(1,255)}"  # BLOCKED subnet!
            src_port = random.randint(1024, 65535)
            pkt = Packet(src_ip, self.target_ip, "TCP", src_port, 80)
            print(f"💥 SYN[{self.stats['total']}] {src_ip}:{src_port}→80")
            self.stats['total'] += 1
            time.sleep(0.001)  # 1000 pps per thread

    def udp_flood(self):
        while True:
            src_ip = f"{random.randint(100,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,255)}"
            pkt = Packet(src_ip, self.target_ip, "UDP", random.randint(1,65535), 53)
            print(f"🌊 UDP[{self.stats['total']}] {src_ip}→53")
            self.stats['total'] += 1
            time.sleep(0.0005)

def main():
    print("💥 DDOS SIMULATOR v2.0 - FLOOD ATTACK!")
    print("Target: 192.168.1.1 | Press Ctrl+C to stop")
    print("="*60)
    
    sim = DDoSSimulator("192.168.1.1")
    
    # 20 simultaneous attacker threads
    for i in range(20):
        t = threading.Thread(target=sim.syn_flood, daemon=True)
        t.start()
        time.sleep(0.1)
    
    try:
        while True:
            print(f"\r📊 ATTACK STATS: {sim.stats['total']:,} packets flooded...", end="")
            time.sleep(1)
    except KeyboardInterrupt:
        print(f"\n🛑 ATTACK STOPPED: {sim.stats['total']:,} packets sent!")

if __name__ == "__main__":
    main()
