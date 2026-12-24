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
        }
    </style>
</head>
<body>
    <div class="box">
        <h1>NetSentinel</h1>
        <h3>Network Anomaly Detector</h3>
        <p>System Status: Ready</p>
        <form method="POST">
            <input name="ip" placeholder="Enter test IP address" required>
            <button type="submit">Check Activity</button>
        </form>
        {% if result %}
            <h3>Detection Result: {{ result }}</h3>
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
            result = detector.detect(ip)

    return render_template_string(HTML, result=result)

if __name__ == "__main__":
    app.run(debug=True)