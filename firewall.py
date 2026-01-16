import ipaddress
from collections import defaultdict
import time

class Rule:
    def __init__(self, action, source_ip_cidr, port=None, protocol=None):
        self.action = action.lower()
        self.source_network = ipaddress.ip_network(source_ip_cidr, strict=False)
        self.port = int(port) if port and port != "*" else None
        self.protocol = protocol.upper() if protocol and protocol != "*" else None

    def matches(self, packet):
        packet_ip = ipaddress.ip_address(packet.source_ip)
        if packet_ip not in self.source_network: return False
        if self.protocol and self.protocol != packet.protocol: return False
        if self.port and self.port != packet.dest_port: return False
        return True

    def __repr__(self):
        return f"Rule({self.action.upper()}: IP={self.source_network})"

class StatefulFirewall:
    def __init__(self, rules_file="rules.conf"):
        self.rules = []
        self.connection_table = {}
        self.rule_hits = defaultdict(int)
        self.load_rules(rules_file)

    def load_rules(self, filepath):
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'): continue
                    parts = line.split()
                    rule = Rule(parts[0], parts[1], parts[2] if len(parts)>2 else "*", parts[3] if len(parts)>3 else "*")
                    self.rules.append(rule)
                    print(f"Loaded: {rule}")
        except:
            print("Using default rules")
            self.rules = [Rule("allow", "0.0.0.0/0", 80, "TCP"), Rule("allow", "0.0.0.0/0", 443, "TCP")]

    def is_tcp_syn(self, packet):
        return (packet.protocol == "TCP" and 
                packet.dest_port in [80, 443, 22, 53] and
                not packet.source_ip.startswith(("192.168.", "10.")))

    def get_connection_key(self, packet):
        return (packet.source_ip, packet.source_port, packet.dest_ip, packet.dest_port)

    def get_reverse_key(self, packet):
        return (packet.dest_ip, packet.dest_port, packet.source_ip, packet.source_port)

    def cleanup_expired(self):
        current_time = time.time()
        expired = [key for key, expiry in self.connection_table.items() if current_time > expiry]
        for key in expired: del self.connection_table[key]

    def inspect_packet(self, packet):
        self.cleanup_expired()
        self.rule_hits["total"] += 1

        reverse_key = self.get_reverse_key(packet)
        if reverse_key in self.connection_table:
            self.rule_hits["stateful"] += 1
            return "allow", "STATEFUL ESTABLISHED"

        if self.is_tcp_syn(packet):
            for rule in self.rules:
                if rule.matches(packet):
                    key = self.get_connection_key(packet)
                    self.connection_table[key] = time.time() + 60
                    self.rule_hits[f"syn_{rule.action}"] += 1
                    return rule.action, f"SYN ALLOWED: {key}"

        for rule in self.rules:
            if rule.matches(packet):
                self.rule_hits[f"{rule.action}"] += 1
                return rule.action, str(rule)

        self.rule_hits["block"] += 1
        return "block", "Default DENY"
