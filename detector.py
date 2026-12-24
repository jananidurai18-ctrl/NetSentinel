
class NetworkDetector:
    def __init__(self):
        self.ip_requests = {}

    def analyze(self, ip):
        self.ip_requests[ip] = self.ip_requests.get(ip, 0) + 1

        count = self.ip_requests[ip]

        if count <= 5:
            score = 10
            level = "Low Risk"
            status = "Normal Activity"

        elif count <= 10:
            score = 45
            level = "Medium Risk"
            status = "Suspicious Activity"

        else:
            score = 85
            level = "High Risk"
            status = "High Activity Detected"

        return {
            "ip": ip,
            "risk_score": score,
            "risk_level": level,
            "status": status
        }
