
import ipaddress
import re
import requests
import dns.resolver
import whois

from flask import Flask, request, jsonify

app = Flask(__name__)

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def get_data():
    return request.get_json(silent=True) or {}


def valid_domain(domain):
    return bool(
        isinstance(domain, str)
        and DOMAIN_PATTERN.fullmatch(domain.strip())
    )


def error(message, status=400):
    return jsonify({"error": message}), status


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "service": "NOX HACK API"
    })


@app.route("/api/ip", methods=["POST"])
def ip_lookup():
    data = get_data()
    ip = str(data.get("ip", "")).strip()

    try:
        if not ip:
            response = requests.get(
                "https://api.ipify.org?format=json",
                timeout=8
            )
            response.raise_for_status()
            ip = response.json().get("ip", "")

        parsed = ipaddress.ip_address(ip)

        if not parsed.is_global:
            return error("يُسمح بالبحث عن عناوين IP العامة فقط.")

        response = requests.get(
            f"https://ipapi.co/{ip}/json/",
            timeout=10
        )
        response.raise_for_status()

        result = response.json()

        if result.get("error"):
            return error("تعذر الحصول على معلومات عنوان IP.")

        return jsonify({
            "ip": ip,
            "version": parsed.version,
            "country": result.get("country_name"),
            "country_code": result.get("country_code"),
            "city": result.get("city"),
            "region": result.get("region"),
            "postal": result.get("postal"),
            "timezone": result.get("timezone"),
            "latitude": result.get("latitude"),
            "longitude": result.get("longitude"),
            "organization": result.get("org"),
            "asn": result.get("asn")
        })

    except ValueError:
        return error("عنوان IP غير صالح.")

    except requests.RequestException:
        return error("تعذر الاتصال بخدمة معلومات IP.", 502)

    except Exception:
        app.logger.exception("IP lookup failed")
        return error("حدث خطأ داخلي.", 500)


@app.route("/api/dns", methods=["POST"])
def dns_lookup():
    data = get_data()
    domain = str(data.get("domain", "")).strip().lower()

    if not valid_domain(domain):
        return error("اسم النطاق غير صالح.")

    records = {}
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    for record_type in record_types:
        try:
            answers = resolver.resolve(domain, record_type)
            records[record_type] = [str(answer) for answer in answers]

        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout
        ):
            records[record_type] = []

        except Exception:
            records[record_type] = []

    return jsonify({
        "domain": domain,
        "records": records
    })


@app.route("/api/domain", methods=["POST"])
def domain_lookup():
    data = get_data()
    domain = str(data.get("domain", "")).strip().lower()

    if not valid_domain(domain):
        return error("اسم النطاق غير صالح.")

    try:
        result = whois.whois(domain)

        def clean(value):
            if isinstance(value, list):
                return [str(x) for x in value]
            if value is None:
                return None
            return str(value)

        output = {
            "domain": domain,
            "registrar": clean(result.registrar),
            "creation_date": clean(result.creation_date),
            "expiration_date": clean(result.expiration_date),
            "updated_date": clean(result.updated_date),
            "name_servers": clean(result.name_servers),
            "status": clean(result.status),
            "emails": clean(result.emails),
            "org": clean(result.org),
            "country": clean(result.country)
        }

        return jsonify(output)

    except Exception:
        app.logger.exception("WHOIS lookup failed")
        return error("تعذر الحصول على بيانات WHOIS لهذا النطاق.", 502)


@app.errorhandler(404)
def not_found(_):
    return jsonify({"error": "المسار غير موجود."}), 404


@app.errorhandler(405)
def method_not_allowed(_):
    return jsonify({"error": "طريقة الطلب غير مدعومة."}), 405


@app.errorhandler(500)
def internal_error(_):
    return jsonify({"error": "حدث خطأ داخلي في الخادم."}), 500
