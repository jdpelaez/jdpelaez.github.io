#!/usr/bin/env python3
"""Malware2CTI: retrieve one existing public VirusTotal file report by hash."""
import argparse
import getpass
import json
import os
import re
import sys
import urllib.error
import urllib.request

BASE = "https://www.virustotal.com/api/v3/files/"
ALGORITHMS = {32: "md5", 40: "sha1", 64: "sha256"}
MAX_BYTES = 2_000_000


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_hash(value):
    value = value.strip().lower()
    if len(value) not in ALGORITHMS or not re.fullmatch(r"[a-f0-9]+", value):
        raise ValueError("Provide one valid MD5, SHA-1 or SHA-256 digest.")
    return value


def validate_report(payload, digest):
    if not isinstance(payload, dict):
        raise ValueError("Unexpected response.")
    data = payload.get("data")
    if not isinstance(data, dict) or data.get("type") != "file":
        raise ValueError("Expected a VirusTotal file report.")
    attrs = data.get("attributes")
    if not isinstance(attrs, dict):
        raise ValueError("Missing report attributes.")
    observed = attrs.get(ALGORITHMS[len(digest)])
    if not isinstance(observed, str) or observed.lower() != digest:
        raise ValueError("Response digest does not match the query.")
    return payload


def retrieve(digest, key):
    request = urllib.request.Request(
        BASE + digest, headers={"x-apikey": key, "Accept": "application/json"},
        method="GET")
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(request, timeout=30) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Report exceeds the workbench's 2 MB import limit.")
    return validate_report(json.loads(raw), digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hash", help="One previously known, non-confidential file digest")
    parser.add_argument("-o", "--output", required=True,
                        help="New local JSON file (existing files are not overwritten)")
    args = parser.parse_args()
    try:
        digest = normalize_hash(args.hash)
        key = os.environ.get("VT_API_KEY") or getpass.getpass("Your VirusTotal API key: ")
        if not key.strip():
            raise ValueError("An API key is required.")
        payload = retrieve(digest, key.strip())
        with open(args.output, "x", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
        print("Report saved locally. Import it into Malware2CTI's Report comparison panel.")
        return 0
    except urllib.error.HTTPError as error:
        statuses = {401: "Authentication failed.", 403: "Access forbidden.",
                    404: "No report found for this digest.", 429: "Quota or rate limit reached."}
        print(statuses.get(error.code, "VirusTotal HTTP error: " + str(error.code)),
              file=sys.stderr)
    except (urllib.error.URLError, TimeoutError):
        print("Network unavailable or request timed out; not a negative match.", file=sys.stderr)
    except FileExistsError:
        print("Output already exists; choose a new filename.", file=sys.stderr)
    except (ValueError, OSError):
        print("Invalid digest, unexpected report, or local file error.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
