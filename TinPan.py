import requests
from bs4 import BeautifulSoup
from flask import Flask,jsonify,render_template, request
import re
from urllib.parse import urlparse

app = Flask(__name__)

@app.route("/")
def home():
    return render_template("TinPan site.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json()
    url = data.get("url")

    result = analyze_url(url)

    return jsonify(result)

def analyze_url_structure(url, domain):
    score = 0
    reasons = []

    suspicious_words = ["login", "verify", "secure", "account", "update"]

    for word in suspicious_words:
        if word in url.lower():
            score += 15
            reasons.append(f"Suspicious keyword in URL: '{word}'")

    if domain.count(".") > 2:
        score += 20
        reasons.append("Excessive subdomains detected.")

    if re.match(r"\d+\.\d+\.\d+\.\d+", domain):
        score += 30
        reasons.append("Uses IP address instead of domain name.")

    if len(url) > 75:
        score += 10
        reasons.append("Unusually long URL.")

    return score, reasons

def analyze_page_content(soup, domain):
    score = 0
    reasons = []

    page_text = soup.get_text().lower()

    # --- Password Form Detection ---
    forms = soup.find_all("form")
    for form in forms:
        inputs = form.find_all("input")
        for input_tag in inputs:
            if input_tag.get("type") == "password":
                score += 25
                reasons.append("Contains password input field.")
                break

    # --- Urgency Language ---
    urgent_words = [
        "verify your account",
        "urgent",
        "suspended",
        "immediately",
        "confirm your identity"
    ]

    for word in urgent_words:
        if word in page_text:
            score += 15
            reasons.append(f"Urgency-based phrase detected: '{word}'")

    # --- External Links ---
    links = soup.find_all("a")
    for link in links:
        href = link.get("href")
        if href and "http" in href:
            link_domain = urlparse(href).netloc
            if link_domain and link_domain not in domain:
                score += 10
                reasons.append("Contains external domain links.")
                break

    # --- External Scripts ---
    scripts = soup.find_all("script")
    for script in scripts:
        src = script.get("src")
        if src and "http" in src:
            script_domain = urlparse(src).netloc
            if script_domain and script_domain not in domain:
                score += 10
                reasons.append("Loads external scripts from another domain.")
                break

    return score, reasons

def finalize_score(score, reasons):
    score = min(score, 100)

    if score > 70:
        verdict = "High Risk: Strong phishing indicators detected."
        attack_chain = [
            "Fake login page appears",
            "Credentials harvested",
            "Account takeover",
            "Financial or data theft"
        ]
    elif score > 40:
        verdict = "Moderate Risk: Suspicious signals detected."
        attack_chain = [
            "User may be redirected",
            "Sensitive data could be requested",
            "Potential credential misuse"
        ]
    else:
        verdict = "Low Risk: No strong phishing signals detected."
        attack_chain = []

    full_message = verdict + "<br><br>" + "<br>".join(reasons)

    return {
        "score": score,
        "message": full_message,
        "attack_chain": attack_chain
    }

def analyze_url(url):
    score = 0
    reasons = []

    parsed = urlparse(url)
    domain = parsed.netloc

    # --- URL Heuristics ---
    url_score, url_reasons = analyze_url_structure(url, domain)
    score += url_score
    reasons.extend(url_reasons)

    # --- Try Fetching Page ---
    try:
        response = requests.get(url, timeout=5)
        html = response.text
    except:
        score += 30
        reasons.append("Unable to fetch site content.")
        return finalize_score(score, reasons)

    soup = BeautifulSoup(html, "html.parser")

    # --- Content Analysis ---
    content_score, content_reasons = analyze_page_content(soup, domain)
    score += content_score
    reasons.extend(content_reasons)

    return finalize_score(score, reasons)

if __name__ == "__main__":
    app.run(debug=True)