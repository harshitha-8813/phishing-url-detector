# Phishing URL Detector

A machine learning model that scores how likely a URL is to be phishing, using only the URL text. It never opens the site.

## Results
Tested on 42,885 URLs from domains not seen in training:
- Accuracy: 86%
- Phishing precision: 96%
- Phishing recall: 66%

## How to run
1. Download the PhiUSIIL Phishing URL Dataset from the UCI Machine Learning Repository.
2. Put `PhiUSIIL_Phishing_URL_Dataset.csv` in this folder.
3. Run:

```bash
pip install -r requirements.txt
python detector.py
```

## Limitations
It misses about 1 in 3 phishing URLs, so a low score does not mean a link is safe. This is a learning project, not a security tool.
