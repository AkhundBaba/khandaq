#!/usr/bin/env python3
"""Downloads the inputs of the daily content bundle into one folder.

    python3 fetch_feeds.py --out feeds/ --cpes cpes.txt [--only kev,epss,...]

Writes (each checked before it is kept):

    cisa_kev.json        CISA Known Exploited Vulnerabilities (CC0)
    epss_scores.csv      FIRST EPSS daily scores, decompressed
    loldrivers.json      LOLDrivers drivers.json (Apache-2.0)
    forge/yara-rules-core.kqr   YARA Forge core set, latest release, digest-checked,
                         encoded (kqrules.py): antivirus products quarantine
                         plain rule text, also on the signing machine
    nvd/<vendor>_<product>_<n>.json   NVD CVE API 2.0 pages per catalog CPE
    sources.json         what came from where: URL, bytes, SHA-256, time

`cpes.txt` is `khandaq-publish catalog-cpes` output. NVD_API_KEY in the
environment raises NVD's rate limit (50 instead of 5 requests per 30 s).
A source that fails after retries stops the run (exit 1) unless it is listed
in --optional; then it is left out and reported in sources.json. Standard
library only: this runs in CI next to secrets.
"""
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

import kqrules

UA = "khandaq-publish-content/1 (+https://www.al-khandaq.com)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URLS = [
    "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "https://epss.cyentia.com/epss_scores-current.csv.gz",
]
LOLDRIVERS_URL = "https://www.loldrivers.io/api/drivers.json"
FORGE_API = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
FORGE_ASSET = "yara-forge-rules-core.zip"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE = 2000
MAX_BYTES = 512 * 1024 * 1024

SOURCES = ["kev", "epss", "loldrivers", "forge", "nvd"]


def get(url, headers=None, tries=5, wait=6.0):
    """GET with retries on network errors, 403/429 and 5xx (NVD answers 403 when rate-limited)."""
    last = None
    for attempt in range(tries):
        req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                body = r.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise ValueError(f"{url}: larger than {MAX_BYTES} bytes")
                return body
        except urllib.error.HTTPError as e:
            last = e
            if e.code not in (403, 429) and e.code < 500:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = e
        time.sleep(wait * (2 ** attempt))
    raise RuntimeError(f"{url}: {last}")


class Run:
    def __init__(self, out):
        self.out = pathlib.Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.record = {"started": now(), "files": {}, "failed": {}}

    def keep(self, name, data, url, note=None):
        path = self.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        entry = {"url": url, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "fetched": now()}
        if note:
            entry["note"] = note
        self.record["files"][name] = entry
        print(f"ok {name}: {len(data)} bytes from {url}")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_kev(data):
    v = json.loads(data)
    n = len(v.get("vulnerabilities") or [])
    if n < 500:
        raise ValueError(f"KEV lists only {n} vulnerabilities")
    return n


def check_epss(text):
    lines = text.splitlines()
    if not lines or not lines[0].startswith("#model_version") or "score_date" not in lines[0]:
        raise ValueError("EPSS CSV has no #model_version/score_date header")
    if len(lines) < 10000:
        raise ValueError(f"EPSS CSV has only {len(lines)} lines")
    if not lines[1].startswith("cve,epss,percentile"):
        raise ValueError("EPSS CSV columns are not cve,epss,percentile")
    return len(lines) - 2


def check_loldrivers(data):
    v = json.loads(data)
    if not isinstance(v, list) or len(v) < 100:
        raise ValueError("LOLDrivers drivers.json is not a list of drivers")
    return len(v)


def fetch_kev(run):
    data = get(KEV_URL)
    n = check_kev(data)
    run.keep("cisa_kev.json", data, KEV_URL, f"{n} vulnerabilities")


def fetch_epss(run):
    last = None
    for url in EPSS_URLS:
        try:
            text = gzip.decompress(get(url, tries=3)).decode("utf-8")
            n = check_epss(text)
            run.keep("epss_scores.csv", text.encode("utf-8"), url, f"{n} scores")
            return
        except Exception as e:  # noqa: BLE001 - try the next mirror
            last = e
            print(f"EPSS {url}: {e}", file=sys.stderr)
    raise RuntimeError(f"EPSS: {last}")


def fetch_loldrivers(run):
    data = get(LOLDRIVERS_URL)
    n = check_loldrivers(data)
    run.keep("loldrivers.json", data, LOLDRIVERS_URL, f"{n} drivers")


def fetch_forge(run):
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    rel = json.loads(get(FORGE_API, headers))
    asset = next((a for a in rel.get("assets", []) if a.get("name") == FORGE_ASSET), None)
    if not asset:
        raise ValueError(f"YARA Forge {rel.get('tag_name')}: no {FORGE_ASSET}")
    data = get(asset["browser_download_url"])
    digest = asset.get("digest") or ""
    sha = hashlib.sha256(data).hexdigest()
    if digest and digest != "sha256:" + sha:
        raise ValueError(f"YARA Forge {FORGE_ASSET}: SHA-256 {sha} does not match GitHub's {digest}")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = [n for n in z.namelist() if n.endswith("yara-rules-core.yar")]
        if not names:
            raise ValueError(f"{FORGE_ASSET} holds no yara-rules-core.yar")
        rules = z.read(names[0])
    if b"rule " not in rules:
        raise ValueError("yara-rules-core.yar holds no rules")
    rules.decode("utf-8")
    # Never written plain (kqrules.py); `khandaq-publish content --forge` reads it encoded.
    run.keep("forge/yara-rules-core.kqr", kqrules.encode(rules), asset["browser_download_url"],
             f"tag {rel.get('tag_name')}, zip sha256 {sha}, plain sha256 {hashlib.sha256(rules).hexdigest()}, kqrules1-encoded"
             + ("" if digest else " (GitHub gave no digest)"))


def nvd_pages(cpe, key):
    """Every NVD page for one `vendor:product` (CPE-escaped)."""
    wait = 0.7 if key else 6.5
    headers = {"apiKey": key} if key else {}
    start, total, pages = 0, None, []
    while total is None or start < total:
        q = urllib.parse.urlencode({
            "virtualMatchString": f"cpe:2.3:a:{cpe}",
            "resultsPerPage": NVD_PAGE,
            "startIndex": start,
        })
        url = f"{NVD_API}?{q}"
        body = get(url, headers, tries=6, wait=wait * 2)
        page = json.loads(body)
        total = int(page.get("totalResults", 0))
        pages.append((url, body))
        start += NVD_PAGE
        time.sleep(wait)
    return pages


def fetch_nvd(run, cpes_file, limit=None):
    key = os.environ.get("NVD_API_KEY", "").strip()
    cpes = [l.strip() for l in pathlib.Path(cpes_file).read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    if limit:
        cpes = cpes[:limit]
    failed = []
    for cpe in cpes:
        safe = cpe.replace("\\", "").replace(":", "_").replace("/", "_").replace("+", "plus")
        try:
            for i, (url, body) in enumerate(nvd_pages(cpe, key)):
                run.keep(f"nvd/{safe}_{i}.json", body, url)
        except Exception as e:  # noqa: BLE001 - reported below
            failed.append(f"{cpe}: {e}")
            print(f"NVD {cpe}: {e}", file=sys.stderr)
    if failed:
        raise RuntimeError(f"NVD: {len(failed)} of {len(cpes)} products failed: " + "; ".join(failed[:5]))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cpes", help="khandaq-publish catalog-cpes output (needed for nvd)")
    ap.add_argument("--only", default=",".join(SOURCES), help="comma-separated: " + ",".join(SOURCES))
    ap.add_argument("--optional", default="", help="sources whose failure only leaves them out")
    ap.add_argument("--nvd-limit", type=int, help="first N catalog CPEs only (dry runs)")
    a = ap.parse_args(argv)
    only = [s for s in a.only.split(",") if s]
    optional = {s for s in a.optional.split(",") if s}
    for s in only + list(optional):
        if s not in SOURCES:
            ap.error(f"unknown source {s}")
    run = Run(a.out)
    steps = {
        "kev": lambda: fetch_kev(run),
        "epss": lambda: fetch_epss(run),
        "loldrivers": lambda: fetch_loldrivers(run),
        "forge": lambda: fetch_forge(run),
        "nvd": lambda: fetch_nvd(run, a.cpes or ap.error("--cpes is needed for nvd"), a.nvd_limit),
    }
    status = 0
    for s in only:
        try:
            steps[s]()
        except Exception as e:  # noqa: BLE001 - one source must not hide the others' errors
            run.record["failed"][s] = str(e)
            print(f"{'warning' if s in optional else 'error'}: {s}: {e}", file=sys.stderr)
            if s not in optional:
                status = 1
    run.record["finished"] = now()
    (run.out / "sources.json").write_text(json.dumps(run.record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return status


if __name__ == "__main__":
    sys.exit(main())
