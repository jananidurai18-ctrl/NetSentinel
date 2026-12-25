
import ipaddress


class NetworkDetector:

    def analyze(self, ip, request_count=1):
        try:
            address = ipaddress.ip_address(ip.strip())
        except ValueError:
            raise ValueError("Please enter a valid IPv4 or IPv6 address.")

        if request_count <= 5:
            score = 10
            level = "Low Risk"
            status = "Normal Activity"
            recommendation = "No unusual activity detected."

        elif request_count <= 10:
            score = 45
            level = "Medium Risk"
            status = "Suspicious Activity"
            recommendation = "Monitor this IP activity."

        else:
            score = 85
            level = "High Risk"
            status = "High Activity Detected"
            recommendation = "Review this activity."

        return {
            "ip": str(address),
            "risk_score": score,
            "risk_level": level,
            "status": status,
            "recommendation": recommendation,
            "request_count": request_count
        }
