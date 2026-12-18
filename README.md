# Mail Check

A command-line tool that reads emails saved as .eml files, lists the signs that each one is phishing, gives it a risk score and writes an audit report. It never opens a link or an attachment.

**Built for:** Workora Cyber Security, Task 3 (Email Risk Analyzer)

![The tool running in a terminal](screenshot.png)

## What it does

- Reads the sender, Reply-To, Return-Path and the servers the email passed through
- Reads SPF, DKIM and DMARC from your own mail server's header, and ignores headers the sender forged
- Spots look-alike domains: swapped characters, one letter off, the real name inside another domain, and letters from other alphabets
- Checks every link: text that shows another address, IP addresses, shorteners, punycode and plain http
- Finds wording that rushes you or asks for a password, a code or money, and skips advice such as "Do not share this code"
- Scores each email from 0 to 100 and writes an audit report to print as PDF

## Run it

1. Install Python 3.10 or newer.
2. Rate the practice inbox: `python mailcheck.py data/inbox`.
3. See everything about one email: `python mailcheck.py data/inbox/phish-parcel-fee.eml`.
4. Write the report: `python mailcheck.py data/inbox --report report.html --notes notes.txt`, then open report.html in a browser and print it to PDF.
5. Run the checks: `python check.py`.

## How I checked it

- `python check.py` — all 16 checks passed.
- I also tested the analyzer with the practice inbox, generated `report.html`, and reviewed the risk scores and phishing indicators.
## Handling the samples

The practice emails are made up: their domains end in .example or .test and their IP addresses are kept for documentation, so no link goes anywhere real. Mail Check only reads the files; it never opens a link or an attachment.

## What this project taught me
I learned how to analyze email headers, check suspicious links, identify phishing indicators, and calculate email risk scores. The challenging part was combining different security checks into one analyzer. Next, I want to improve the tool and learn more about real-world email security.
