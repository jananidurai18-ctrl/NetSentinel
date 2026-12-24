
from flask import Flask, render_template_string, request
from detector import NetworkDetector

app = Flask(__name__)
detector = NetworkDetector()

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>NetSentinel</title>
    <style>
        body {
            font-family: Arial;
            background: #101827;
            color: white;
            text-align: center;
            padding: 40px;
        }
        .box {
            background: #1e293b;
            padding: 25px;
            border-radius: 12px;
            max-width: 500px;
            margin: auto;
        }
        input, button {
            padding: 12px;
            margin: 8px;
            border-radius: 6px;
        }
        button {
            background: #16a34a;
            color: white;
            border: none;
            cursor: pointer;
        }
        .result {
            margin-top: 20px;
            padding: 15px;
            background: #334155;
            border-radius: 8px;
        }
    </style>
</head>
<body>
    <div class="box">
        <h1>NetSentinel</h1>
        <h3>Intelligent Network Threat & Risk Analyzer</h3>
        <p>System Status: Ready</p>

        <form method="POST">
            <input name="ip"
                   placeholder="Enter test IP address"
                   required>
            <button type="submit">Analyze Activity</button>
        </form>

        {% if result %}
        <div class="result">
            <h3>Detection Result</h3>
            <p>IP Address: {{ result.ip }}</p>
            <p>Risk Score: {{ result.risk_score }}/100</p>
            <p>Risk Level: {{ result.risk_level }}</p>
            <p>Status: {{ result.status }}</p>
        </div>
        {% endif %}
    </div>
</body>
</html>
"""

@app.route("/", methods=["GET", "POST"])
def home():
    result = None

    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        if ip:
            result = detector.analyze(ip)

    return render_template_string(HTML, result=result)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
