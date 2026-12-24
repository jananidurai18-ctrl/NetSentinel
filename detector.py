
import time
from collections import defaultdict

class NetworkDetector:

    def __init__(self):
        self.connections = defaultdict(int)

    def detect(self, source_ip):
        self.connections[source_ip] += 1

        if self.connections[source_ip] > 20:
            return "Suspicious Activity"
        return "Normal Activity"

if __name__ == "__main__":

    detector = NetworkDetector()

    print("NetSentinel Detection Module")
    print("----------------------------")

    test_ips = [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.10"
    ]

    for ip in test_ips:
        result = detector.detect(ip)
        print("IP:", ip, "| Status:", result)
        time.sleep(1)

    print("----------------------------")
    print("Detection Module Ready")
