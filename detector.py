
import ipaddress
import requests


class NetworkDetector:

    def analyze(self, ip, request_count=1):
        try:
            address = ipaddress.ip_address(ip.strip())
        except ValueError:
            raise ValueError("Please enter a valid IPv4 or IPv6 address.")

        if not address.is_global:
            raise ValueError(
                "Please enter a public IP address. Private and reserved IPs cannot be checked."
            )

        try:
            response = requests.post(
                "https://ipguardian.net/api/check",
                json=str(address),
                headers={"Content-Type": "application/json"},
                timeout=10
            )
            response.raise_for_status()
            data = response.json()

        except requests.RequestException:
            raise RuntimeError(
                "IP reputation service is temporarily unavailable. Please try again."
            )
        except ValueError:
            raise RuntimeError("Invalid response from the IP reputation service.")

        result = data.get("results")

        if not data.get("success") or not isinstance(result, dict):
            raise RuntimeError("Could not retrieve IP reputation information.")

        sources = result.get("sources", [])
        found = result.get("found", False)

        if found:
            level = "Listed"
            status = "Found in public blocklists"
            recommendation = (
                "This IP appears in one or more public blocklists. "
                "Review the matching sources before drawing conclusions."
            )
        else:
            level = "Not listed"
            status = "No match in checked blocklists"
            recommendation = (
                "No match was found in the checked lists. "
                "This does not guarantee that the IP is safe."
            )

        return {
            "ip": str(address),
            "risk_score": None,
            "risk_level": level,
            "status": status,
            "recommendation": recommendation,
            "request_count": len(sources),
            "sources": sources
        }
