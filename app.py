
from flask import Flask, render_template_string, request
from detector import NetworkDetector

app = Flask(__name__)
detector = NetworkDetector()

HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetSentinel | Network Security</title>

    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: Arial, sans-serif;
            background: #080f1e;
            color: #e2e8f0;
            min-height: 100vh;
        }

        header {
            padding: 22px 7%;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid #1e293b;
        }

        .logo {
            font-size: 25px;
            font-weight: bold;
            color: #38bdf8;
        }

        .status {
            color: #4ade80;
            font-size: 13px;
        }

        .container {
            max-width: 950px;
            margin: 65px auto;
            padding: 20px;
            text-align: center;
        }

        .tag {
            color: #38bdf8;
            letter-spacing: 3px;
            font-size: 12px;
            margin-bottom: 18px;
        }

        h1 {
            font-size: 42px;
            margin-bottom: 15px;
        }

        .subtitle {
            color: #94a3b8;
            line-height: 1.7;
            margin-bottom: 35px;
        }

        .panel {
            background: #111c30;
            border: 1px solid #263750;
            padding: 32px;
            border-radius: 16px;
            max-width: 650px;
            margin: auto;
            text-align: left;
        }

        .panel h2 {
            margin-bottom: 10px;
        }

        .panel p {
            color: #94a3b8;
            font-size: 14px;
            margin-bottom: 20px;
        }

        form {
            display: flex;
            gap: 10px;
        }

        input {
            flex: 1;
            min-width: 0;
            padding: 14px;
            border: 1px solid #334155;
            border-radius: 8px;
            background: #080f1e;
            color: white;
            outline: none;
        }

        button {
            padding: 14px 20px;
            background: #0284c7;
            color: white;
            border: none;
            border-radius: 8px;
            cursor: pointer;
            font-weight: bold;
        }

        button:hover {
            background: #0369a1;
        }

        .result {
            margin-top: 25px;
            padding: 22px;
            background: #0b1628;
            border: 1px solid #334155;
            border-radius: 12px;
        }

        .result h3 {
            color: #38bdf8;
            margin-bottom: 16px;
        }

        .result p {
            color: #e2e8f0;
            margin: 12px 0;
        }

        .note {
            margin-top: 18px;
            color: #94a3b8;
            font-size: 12px;
            line-height: 1.6;
        }

        footer {
            text-align: center;
            padding: 25px;
            color: #64748b;
            font-size: 12px;
        }

        @media (max-width: 600px) {
            header {
                padding: 18px;
            }

            .container {
                margin: 35px auto;
            }

            h1 {
                font-size: 30px;
            }

            .panel {
                padding: 22px;
            }

            form {
                flex-direction: column;
            }

            button {
                width: 100%;
            }
        }
    </style>
</head>

<body>

<header>
    <div class="logo">◈ NetSentinel</div>
    <div class="status">● SYSTEM READY</div>
</header>

<div class="container">

    <div class="tag">NETWORK SECURITY ANALYSIS</div>

    <h1>Intelligent Network<br>Threat & Risk Analyzer</h1>

    <div class="subtitle">
        A web-based prototype for demonstrating
        network activity risk analysis.
    </div>

    <div class="panel">

        <h2>Network Analysis</h2>
        <p>Enter an IP address to view the demonstration result.</p>

        <form method="POST">
            <input
                type="text"
                name="ip"
                placeholder="Enter test IP address"
                required
            >
            <button type="submit">Analyze Activity</button>
        </form>

        {% if result %}
        <div class="result">

            <h3>Analysis Result</h3>

            <p>IP Address: {{ result.ip }}</p>
            <p>Risk Score: {{ result.risk_score }}/100</p>
            <p>Risk Level: {{ result.risk_level }}</p>
            <p>Detection Status: {{ result.status }}</p>
            <p>Request Count: {{ result.request_count }}</p>
<p>Recommendation: {{ result.recommendation }}</p>

        </div>
        {% endif %}

    </div>

    <div class="note">
        Educational prototype only. Results are generated
        using basic demonstration rules and do not represent
        verified live network threat detection.
    </div>

</div>

<footer>
    NetSentinel © 2026 | Network Security Project
</footer>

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
