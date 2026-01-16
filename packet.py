import random
import ipaddress

class Packet:
    def __init__(self, source_ip, dest_ip, protocol, source_port, dest_port=None, payload=""):
        self.source_ip = source_ip
        self.dest_ip = dest_ip
        self.protocol = protocol.upper()
        self.source_port = int(source_port)
        self.dest_port = int(dest_port) if dest_port else random.randint(1024, 65535)
        self.payload = payload

    def __repr__(self):
        return f"Packet({self.source_ip}:{self.source_port}→{self.dest_ip}:{self.dest_port} {self.protocol})"

    @staticmethod
    def generate_random():
        protocols = ['TCP', 'UDP', 'ICMP']
        protocol = random.choice(protocols)
        
        if random.choice([True, False]):
            src = f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
            dst = f"192.168.1.{random.randint(1,100)}"
            src_port = random.randint(1024, 65535)
            dest_port = random.choice([80, 443, 22, 53])
        else:
            src = f"192.168.1.{random.randint(1,100)}"
            dst = f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
            src_port = random.choice([80, 443, 22, 53])
            dest_port = random.randint(1024, 65535)
        
        return Packet(src, dst, protocol, src_port, dest_port)

if __name__ == "__main__":
    pkt = Packet.generate_random()
    print(f"Generated: {pkt}")
