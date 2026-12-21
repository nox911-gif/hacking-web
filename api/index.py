
import io
import re
import json
import socket
import zipfile
import requests
import dns.resolver
import whois

from flask import Flask, request, jsonify, send_file

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

TIMEOUT = 8


def valid_domain(value):
    value = value.strip().lower()

    if len(value) > 253:
        return False

    return bool(re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
        value
    ))


@app.route("/api/ip", methods=["GET"])
def ip_lookup():
    target = request.args.get("ip", "").strip()

    try:
        if target:
            import ipaddress
            address = ipaddress.ip_address(target)

            if not address.is_global:
                return jsonify({"error": "عنوان IP عام مطلوب"}), 400
        else:
            target = requests.get(
                "https://api.ipify.org",
                timeout=TIMEOUT
            ).text.strip()

        result = requests.get(
            f"https://ipapi.co/{target}/json/",
            timeout=TIMEOUT
        )
        result.raise_for_status()

        data = result.json()

        if data.get("error"):
            return jsonify({"error": "تعذر العثور على معلومات IP"}), 400

        fields = [
            "ip", "version", "city", "region",
            "country_name", "country_code", "org",
            "postal", "timezone", "latitude", "longitude"
        ]

        return jsonify({
            key: data.get(key) for key in fields
        })

    except Exception:
        return jsonify({"error": "تعذر إتمام فحص IP"}), 500


@app.route("/api/dns", methods=["GET"])
def dns_lookup():
    domain = request.args.get("domain", "").strip()

    if not valid_domain(domain):
        return jsonify({"error": "اسم نطاق غير صالح"}), 400

    records = {}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = TIMEOUT

    for record_type in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        try:
            answers = resolver.resolve(domain, record_type)
            records[record_type] = [
                str(answer) for answer in answers
            ]
        except Exception:
            records[record_type] = []

    return jsonify({
        "domain": domain,
        "records": records
    })


@app.route("/api/domain", methods=["GET"])
def domain_analyzer():
    domain = request.args.get("domain", "").strip().lower()

    if not valid_domain(domain):
        return jsonify({"error": "اسم نطاق غير صالح"}), 400

    try:
        info = whois.whois(domain)

        def clean(value):
            if isinstance(value, list):
                return [str(x) for x in value]
            return str(value) if value else None

        result = {
            "domain": domain,
            "registrar": clean(info.registrar),
            "creation_date": clean(info.creation_date),
            "expiration_date": clean(info.expiration_date),
            "updated_date": clean(info.updated_date),
            "name_servers": clean(info.name_servers),
            "status": clean(info.status),
            "emails": clean(info.emails)
        }

        return jsonify(result)

    except Exception:
        return jsonify({
            "error": "تعذر الحصول على بيانات النطاق"
        }), 502


@app.route("/api/flask-project", methods=["POST"])
def flask_project():
    data = request.get_json(silent=True) or {}

    name = data.get("name", "nox_site")
    title = data.get("title", "موقعي الجديد")

    name = re.sub(r"[^a-zA-Z0-9_-]", "", str(name))[:40]
    title = str(title)[:100]

    if not name:
        name = "nox_site"

    flask_code = f'''from flask import Flask, render_template_string

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body {{
    background: #101014;
    color: #eee;
    font-family: Arial, sans-serif;
    text-align: center;
    padding: 70px 20px;
}}
h1 {{ color: #a78bfa; }}
</style>
</head>
<body>
<h1>{title}</h1>
<p>مرحباً بك في موقعي الجديد.</p>
</body>
</html>
"""

@app.route("/")
def home():
    return render_template_string(HTML)

if __name__ == "__main__":
    app.run(debug=False)
'''

    memory = io.BytesIO()

    with zipfile.ZipFile(memory, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{name}/app.py", flask_code)
        archive.writestr(
            f"{name}/requirements.txt",
            "Flask>=3.0,<4.0\n"
        )

    memory.seek(0)

    return send_file(
        memory,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"{name}.zip"
    )


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "name": "NOX HACK",
        "version": "1.0"
    })


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def not_found(path):
    return jsonify({"error": "API endpoint not found"}), 404
