# Log Analyzer

A Python-based log analyzer with a Flask web interface.

## Features
- Extracts IP addresses and HTTP status codes from logs
- Counts failed login attempts (401 responses)
- Detects suspicious IP addresses (non-private ranges)
- Saves full analysis as CSV
- Simple web interface for uploading and analyzing logs

## Installation

```bash
pip install flask pandas
