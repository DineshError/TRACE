"""Build the generic training corpus for the environment text classifier.

Snippets are written from common patterns seen on real web servers, using
made-up product names. None of them describe Acme Lab hosts.
Run: python intel/build_env_corpus.py
"""
import json
import random
from pathlib import Path

random.seed(7)
PRODUCTS = ["Northwind", "Globex", "Initech", "Umbrella", "Stark", "Wayne", "Hooli", "Vandelay", "Soylent", "Tyrell",
            "Cyberdyne", "Wonka", "Gringotts", "Oscorp", "Pied Piper"]
THINGS = ["customer portal", "online banking", "payments API", "store", "status page", "documentation", "login",
          "reporting dashboard", "claims service", "loan application", "account service", "developer portal"]
TEMPLATES = {
    "Production": [
        "{p} {t} - Sign in. Welcome back. Secure access to your account. Privacy policy. Terms of use. hdr_strict_transport_security",
        "{p} {t}. All systems operational. Contact support. Copyright {p} Inc. hdr_server hdr_x_frame_options",
        "{p} | {t}. Get started today. Pricing. Careers. hdr_content_security_policy hdr_via",
        "Welcome to {p}. {t} for millions of customers. Download the app. hdr_cache_control",
        "{p} {t} API reference, SDKs and guides. Get your production API key. hdr_strict_transport_security",
        "{p} {t}. Read our latest annual report and investor news. hdr_server",
    ],
    "UAT": [
        "{p} {t} [UAT]. User acceptance testing build. Not for customer use. robots_disallow_all hdr_server",
        "{p} {t} - UAT environment. Release candidate {n}. Report issues to the release team. robots_disallow_all",
        "{p} {t} pre-production. Staging release {n}. robots_disallow_all hdr_server",
        "{p} {t} - staging. This is a staging copy of the live site. robots_disallow_all",
        "UAT build {n} of {p} {t}. Sign in with your test credentials. robots_disallow_all",
    ],
    "QA": [
        "{p} {t} - QA. Quality assurance build {n}. Automated regression suite running.",
        "QA environment for {p} {t}. Test data only. Build {n} hdr_server",
        "{p} {t} QA monitoring dashboard. Test run results and quality metrics.",
        "Quality assurance: {p} {t} build {n}. Do not use production data.",
    ],
    "Development": [
        "{p} {t} (DEV). Debugger active. Traceback (most recent call last). DEBUG=True hdr_server",
        "{p} {t} development build {n}. Hot reload enabled. Webpack dev server.",
        "Development server for {p} {t}. Not secure. Debug toolbar. hdr_x_debug_token",
        "{p} {t} dev environment. Werkzeug debugger. console. local development settings",
    ],
    "Testing": [
        "{p} {t} test environment. Spring Boot actuator. status UP. profile test",
        "Test instance of {p} {t}. Integration tests. Mock data. build {n}",
        "{p} {t} - TEST. Automated test harness. Synthetic transactions.",
        "{p} {t} test server. Health check ok. Load test target.",
    ],
    "Sandbox": [
        "Apache2 Default Page: It works. This is the default welcome page used to test the correct operation of the server. sandbox",
        "{p} sandbox. Try the {t} with sample data. Sandbox keys only.",
        "Welcome to nginx! If you see this page, the web server is successfully installed. sandbox",
        "{p} {t} sandbox environment for experiments. Data is reset nightly.",
    ],
}
rows = []
for label, temps in TEMPLATES.items():
    for _ in range(24):
        t = random.choice(temps)
        rows.append({"label": label, "text": t.format(p=random.choice(PRODUCTS), t=random.choice(THINGS), n=random.randint(100, 999))})
random.shuffle(rows)
Path(__file__).with_name("env_corpus.json").write_text(json.dumps(rows, indent=0))
print(len(rows), "examples")
