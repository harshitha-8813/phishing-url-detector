import math, re
from collections import Counter
from urllib.parse import urlsplit

import pandas as pd
import tldextract
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import classification_report, roc_curve
from sklearn.model_selection import GroupShuffleSplit

WORDS = ("login", "verify", "secure", "update", "account", "signin", "bank")
BRANDS = ("paypal", "google", "microsoft", "apple", "amazon", "sbi", "hdfc")

def clean(url):
    return re.sub(r"^(https?://)?(www\.)?", "", url.strip(), flags=re.I)

def entropy(s):
    return -sum(c/len(s) * math.log2(c/len(s)) for c in Counter(s).values()) if s else 0

def reg_domain(url):
    e = tldextract.extract(clean(url))
    return f"{e.domain}.{e.suffix}"

def features(url):
    u = clean(url)
    e = tldextract.extract(u)
    try:
        p = urlsplit("http://" + u)
        host, path, query = p.hostname or "", p.path, p.query
    except ValueError:
        host, path, query = "", "", ""
    low = u.lower()
    outside = low.replace(e.domain.lower(), "", 1)
    return {
        "url_len": len(u), "host_len": len(host), "path_len": len(path),
        "dots": host.count("."), "hyphens": host.count("-"),
        "digits": sum(c.isdigit() for c in u),
        "subdomains": len([s for s in e.subdomain.split(".") if s]),
        "is_ip": int(bool(re.fullmatch(r"\d+(\.\d+){3}", host))),
        "has_at": int("@" in u), "punycode": int("xn--" in host),
        "params": query.count("="), "entropy": entropy(e.domain),
        "words": sum(w in low for w in WORDS),
        "brand_misuse": int(any(b in outside for b in BRANDS)),
    }

print("Loading data, please wait a few minutes...")
df = pd.read_csv("PhiUSIIL_Phishing_URL_Dataset.csv")
df = df.drop_duplicates("URL")
X = pd.DataFrame([features(u) for u in df["URL"]])
y = (df["label"] == 0).astype(int)
groups = df["URL"].map(reg_domain)

print("Training...")
train, test = next(GroupShuffleSplit(1, test_size=0.2, random_state=42)
                   .split(X, y, groups))
model = HistGradientBoostingClassifier().fit(X.iloc[train], y.iloc[train])

prob = model.predict_proba(X.iloc[test])[:, 1]
print(classification_report(y.iloc[test], prob > 0.5))
fpr, tpr, _ = roc_curve(y.iloc[test], prob)
print("Recall at 0.5% false positives:", tpr[fpr <= 0.005].max())

def check(url):
    return model.predict_proba(pd.DataFrame([features(url)]))[0, 1]

while True:
    url = input("URL to check (or q to quit): ").strip()
    if url.lower() == "q":
        break
    print(f"Phishing score: {check(url):.2f}")
