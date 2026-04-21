import requests
import argparse
import json
from urllib.parse import urljoin
import os
from datetime import datetime, timezone
import tarfile
import zstandard as zstd
import shutil
import logging
import subprocess
import sys
import math
import time
# Base URL for the internal Signal Sciences console API
BASE_URL = "https://api.fastly.com"


def convert_to_unixtimestamp(ts_str):
    # Convert a UTC datetime string into a Unix timestamp
    unix_ts = int(
        datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%S")
        .replace(tzinfo=timezone.utc)
        .timestamp()
    )
    return unix_ts


def build_url(kind, start_ts, end_ts, query_block, query_allow, page, limit):
    # Build the request URL depending on whether we are downloading
    # blocked requests or allowed requests
    if kind == "block":
        return (
            f"/ngwaf/v1/workspaces/{args.site}/requests"
            f"?limit={limit}&page={page}"
            f"&q=from%3A{start_ts}%20until%3A{end_ts}%20tag%3Ablocked" + query_block
        )
    elif kind == "allow":
        return (
            f"/ngwaf/v1/workspaces/{args.site}/requests"
            f"?limit={limit}&page={page}"
            f"&q=from%3A{start_ts}%20until%3A{end_ts}%20tag%3A%21%3Dblocked" + query_allow
        )


def download_timeseries(start_ts, end_ts, tmp_file, yyyymmdd, start, end, tag):
    # Download timeseries data for a specific tag
    base_event = f"/ngwaf/v1/workspaces/{args.site}/timeseries?start={start}Z&end={end}Z&metrics={tag}&granularity=60"
    full_url = urljoin(BASE_URL, base_event)
    resp = requests.get(url=full_url, headers={"Fastly-Key": f"{args.apitoken}"})

    logfile = f"{args.customerid}_{args.site}_{args.start}_{args.end}_timeseries-{tag}.log"

    os.makedirs("./log/", exist_ok=True)

    # Write logs both to a file and to stdout
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler("./log/" + logfile),
            logging.StreamHandler(sys.stdout),
        ]
    )
    if resp.status_code == 200:
        data = resp.json()
        items = data.get("data")

        # Append all returned items to a temporary NDJSON file
        with open(tmp_file, "a", encoding="utf-8") as f:
            for item in items:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")

        # Move the temp file to its final destination once finished
        final_filename = f"./output/{args.customerid}_{args.site}/{yyyymmdd}/{args.customerid}_{args.site}_{start}_{end}_{tag}_timeseries.ndjson"
        os.makedirs(os.path.dirname(final_filename), exist_ok=True)
        os.rename(tmp_file, final_filename)

        logging.info(
            "start: %s end: %s start_unixtime: %s end_unixtime: %s : url: %s",
            start, end, start_ts, end_ts, urljoin(BASE_URL, base_event)
        )


def download_events(start_ts, end_ts, tmp_file, yyyymmdd, start, end):
    # Download event data for the given time range
    base_event = f"/ngwaf/v1/workspaces/{args.site}/events?from={start}Z&to={end}Z"
    full_url = urljoin(BASE_URL, base_event)
    resp = requests.get(url=full_url, headers={"Fastly-Key": f"{args.apitoken}"})

    logfile = f"{args.customerid}_{args.site}_{args.start}_{args.end}_event.log"

    os.makedirs("./log/", exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler("./log/" + logfile),
            logging.StreamHandler(sys.stdout),
        ]
    )

    if resp.status_code == 200:
        data = resp.json()
        items = data.get("data")
        totalCount = data.get("totalCount")

        # Save events in NDJSON format
        with open(tmp_file, "a", encoding="utf-8") as f:
            for item in items:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")

        final_filename = f"./output/{args.customerid}_{args.site}/{yyyymmdd}/{args.customerid}_{args.site}_{start}_{end}_flag.ndjson"
        os.makedirs(os.path.dirname(final_filename), exist_ok=True)
        os.rename(tmp_file, final_filename)

        logging.info(
            "start: %s end: %s start_unixtime: %s end_unixtime: %s : totalCount: %s url: %s",
            start, end, start_ts, end_ts, totalCount, urljoin(BASE_URL, base_event)
        )


def download(kind, start_ts, end_ts, start, end, yyyymmdd, query_block, query_allow, tmp_file):
    """
    Download paginated request data.
    If the total result size for the hour is too large, split the hour
    into smaller time windows and retry page-by-page.
    """

    original_start_ts = start_ts
    original_end_ts = end_ts
    total_count_total = 0

    logfile = f"{args.customerid}_{args.site}_{args.start}_{args.end}.log"
    os.makedirs("./log/", exist_ok=True)

    logger = logging.getLogger(__name__)
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        logger.propagate = False

        formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")

        file_handler = logging.FileHandler("./log/" + logfile)
        file_handler.setFormatter(formatter)

        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setFormatter(formatter)

        logger.addHandler(file_handler)
        logger.addHandler(stream_handler)

    # 1) Check total count for the full requested range
    full_url = build_url(kind, start_ts, end_ts,query_block, query_allow, 1, 1)
    full_url = urljoin(BASE_URL, full_url)
    resp = requests.get(url=full_url, headers={"Fastly-Key": f"{args.apitoken}"})

    resp.raise_for_status()

    data = resp.json()
    total_count = data["meta"]["total"]

    # API seems to allow up to 10 pages * 1000 = 10000 records safely per slice
    split_count = max(1, math.ceil(total_count / 10000))

    # Use the actual requested range instead of fixed 3600
    total_range = original_end_ts - original_start_ts
    interval = max(1, math.ceil(total_range / split_count))

    # Ensure temp dir exists, and remove old temp file if present
    os.makedirs(os.path.dirname(tmp_file), exist_ok=True)
    if os.path.exists(tmp_file):
        os.remove(tmp_file)
    open(tmp_file, "a").close()

    current_start_ts = original_start_ts

    # 2) Loop through split intervals
    while current_start_ts < original_end_ts:
        current_end_ts = min(current_start_ts + interval, original_end_ts)
        page = 1

        # 3) Page through each split interval
        while page <= 10:
            page_url = build_url(
                kind,
                current_start_ts,
                current_end_ts,
                query_block,
                query_allow,
                page,
                1000
            )
            full_page_url = urljoin(BASE_URL, page_url)
            resp = requests.get(url=full_page_url, headers={"Fastly-Key": f"{args.apitoken}"})
            resp.raise_for_status()

            page_data = resp.json()
            items = page_data.get("data", [])

            if not items:
                break

            total_count_total += len(items)

            with open(tmp_file, "a", encoding="utf-8") as f:
                for item in items:
                    f.write(json.dumps(item, ensure_ascii=False) + "\n")

            # If fewer than 1000 items came back, there is no next page
            if len(items) < 1000:
                break

            page += 1
            time.sleep(10)

        current_start_ts = current_end_ts

    # 4) Move temp file to final filename only once, after all intervals finish
    final_filename = (
        f"./output/{args.customerid}_{args.site}/{yyyymmdd}/"
        f"{args.customerid}_{args.site}_{start}_{end}_{kind}.ndjson"
    )
    os.makedirs(os.path.dirname(final_filename), exist_ok=True)
    shutil.move(tmp_file, final_filename)

    logger.info(
        "kind=%s start=%s end=%s start_unixtime=%s end_unixtime=%s downloaded=%s url=%s",
        kind,
        start,
        end,
        original_start_ts,
        original_end_ts,
        total_count_total,
        urljoin(
            BASE_URL,
            build_url(
                kind,
                original_start_ts,
                original_end_ts,
                query_block,
                query_allow,
                1,
                1000
            ).replace("/api/v0", "", 1)
        )
    )

def convert_to_timestamp(unix_ts):
    # Convert a Unix timestamp back to a UTC datetime string
    ts_str = datetime.fromtimestamp(unix_ts, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )
    return ts_str


def compress(src_dir):
    # Compress a directory into a .tar.zst file, then remove the original directory
    cctx = zstd.ZstdCompressor(level=19)

    with open(src_dir + ".tar.zst", "wb") as f:
        with cctx.stream_writer(f) as compressor:
            with tarfile.open(fileobj=compressor, mode="w|") as tar:
                tar.add(src_dir, arcname=src_dir)

    shutil.rmtree(src_dir)


def is_utc_midnight(unix_ts: int) -> bool:
    # Check whether the timestamp falls exactly on UTC midnight
    return unix_ts % 86400 == 0


def build_waf_rule(isCorp):
    # Build the WAF rule endpoint for either corp-level or site-level rules
    if isCorp:
        return f"/ngwaf/v1/rules"
    else:
        return f"/ngwaf/v1/workspaces/{args.site}/rules"


def download_wafrule(yyyymmdd):
    # Download both corp-level and site-level WAF rules
    corp_waf_rule = build_waf_rule(True)
    corp_waf_rule = BASE_URL + corp_waf_rule
    tmp_file = f"./output/{args.customerid}_{args.site}/tmp.json"

    resp = requests.get(url=corp_waf_rule, headers={"Fastly-Key": f"{args.apitoken}"})

    if resp.status_code == 200:
        data = resp.json()
        items = data.get("data")

        with open(tmp_file, "a", encoding="utf-8") as f:
            for item in items:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")

        final_filename = f"./output/{args.customerid}_{args.site}/{yyyymmdd}/{args.customerid}_waf_rule.ndjson"
        os.makedirs(os.path.dirname(final_filename), exist_ok=True)
        os.rename(tmp_file, final_filename)

    site_waf_rule = build_waf_rule(False)
    site_waf_rule = BASE_URL + site_waf_rule

    resp = requests.get(url=site_waf_rule, headers={"Fastly-Key": f"{args.apitoken}"})

    if resp.status_code == 200:
        data = resp.json()
        items = data.get("data")

        with open(tmp_file, "a", encoding="utf-8") as f:
            for item in items:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")

        final_filename = f"./output/{args.customerid}_{args.site}/{yyyymmdd}/{args.customerid}_{args.site}_waf_rule.ndjson"
        os.makedirs(os.path.dirname(final_filename), exist_ok=True)
        os.rename(tmp_file, final_filename)


def main():
    # Authenticate using cookies passed as CLI arguments
    # cookies = auth()

    start_unix_ts = convert_to_unixtimestamp(args.start)
    end_unix_ts = convert_to_unixtimestamp(args.end)
    isCompress = False

    tmp_file = f"./output/{args.customerid}_{args.site}/tmp.json"

    # Remove any leftover temporary file from a previous run
    if os.path.exists(tmp_file):
        os.remove(tmp_file)

    if not os.path.exists(f"./output/{args.customerid}_{args.site}/"):
        os.makedirs(os.path.dirname(f"./output/{args.customerid}_{args.site}/"), exist_ok=True)

    # Process data hour by hour until reaching the end timestamp
    while end_unix_ts > start_unix_ts:
        onehour_later_unix_ts = start_unix_ts + 3600
        start_timestamp = convert_to_timestamp(start_unix_ts)
        onehour_later_timestamp = convert_to_timestamp(onehour_later_unix_ts)
        yyyymmdd = datetime.fromtimestamp(start_unix_ts, tz=timezone.utc).strftime("%Y%m%d")

        # At UTC midnight, also fetch WAF rules and prepare daily compression
        if is_utc_midnight(onehour_later_unix_ts):
            isCompress = True
            download_wafrule(yyyymmdd)

        # Download blocked and allowed requests
        download(
            "block",
            start_unix_ts,
            onehour_later_unix_ts,
            start_timestamp,
            onehour_later_timestamp,
            yyyymmdd,
            args.query_block,
            args.query_allow,
            tmp_file
        )
        download(
            "allow",
            start_unix_ts,
            onehour_later_unix_ts,
            start_timestamp,
            onehour_later_timestamp,
            yyyymmdd,
            args.query_block,
            args.query_allow,
            tmp_file
        )

        # Download flagged events
        download_events(
            start_unix_ts,
            onehour_later_unix_ts,
            tmp_file,
            yyyymmdd,
            start_timestamp,
            onehour_later_timestamp,
        )

        # Download general metrics
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "requests_total")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "requests_attack")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "requests_total_blocked")

        # # Download attack signal metrics
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "USERAGENT")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "AWS-SSRF")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "BACKDOOR")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "CMDEXE")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "XSS")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "TRAVERSAL")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "LOG4J-JNDI")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "SQLI")

        # # Download anomaly signal metrics
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "ABNORMALPATH")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "API-SPEC-MISMATCH")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "BHH")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "BLOCKED")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "CODEINJECTION")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "COMPRESSED")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "DECEPTION")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "FASTLY-UNKNOWN-BACKEND")
        download_timeseries(start_unix_ts, onehour_later_unix_ts, tmp_file, yyyymmdd, start_timestamp, onehour_later_timestamp, "FORCEFULBROWSING")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"GRAPHQL-DUPLICATE-VARIABLES")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"GRAPHQL-DEPTH")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"GRAPHQL-MISSING-REQUIRED-OPERATION-NAME")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"GRAPHQL-SYNTAX")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"GRAPHQL-UNDEFINED-VARIABLES")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"HTTP403")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"HTTP404")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"HTTP429")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"HTTP4XX")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"HTTP500")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"HTTP503")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"HTTP5XX")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"RESPONSESPLIT")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"INSECURE-AUTH")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"NOTUTF8")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"MALFORMED-DATA")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SANS")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SIGSCI-IP")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"NO-CONTENT-TYPE")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"NOUA")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"NULLBYTE")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"OOB-DOMAIN")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"PRIVATEFILE")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"rate-limit")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SCANNER")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"IMPOSTOR")


        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"ALLOWED")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"BOT-ANALYSIS")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"DATACENTER")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"DOUBLEENCODING")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"FAIL-OPEN")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"GRAPHQL-API")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"GRAPHQL-IDE")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"GRAPHQL-INTROSPECTION")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"JSON-ERROR")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SITE-FLAGGED-IP")
        download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"TORNODE")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"WEAKTLS")
        # # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"XML-ERROR")

        # # Bot 
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.ACCESSIBILITY")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"CHALLENGE-TOKEN-INVALID")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"CHALLENGE-TOKEN-VALID")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"DOUBLEENCODING")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"CHALLENGED")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"CLIENTSIDE-COOKIE-VALID")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"COMPROMISED-PASSWORD")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.CONTENT-FETCHER")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.MONITORING-SITE-TOOLS")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.ONLINE-MARKETING")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.PAGE-PREVIEW")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.PLATFORM-INTEGRATIONS")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.RESEARCH")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.SEARCH-ENGINE-CRAWLER")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.SEARCH-ENGINE-OPTIMIZATION")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.SECURITY-TOOLS")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SUSPECTED-BAD-BOT")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SUSPECTED-BAD-BOT.HEADLESS")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SUSPECTED-BOT")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SUSPECTED-BOT.AI-CRAWLER")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SUSPECTED-BOT.AI-FETCHER")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"SUSPECTED-BOT.HEADLESS")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.AI-CRAWLER")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"VERIFIED-BOT.AI-FETCHER")

        # # # ATO 
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"LOGINATTEMPT")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"LOGINSUCCESS")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"LOGINFAILURE")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"REGATTEMPT")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"REGSUCCESS")
        # download_timeseries(start_unix_ts,onehour_later_unix_ts,tmp_file,yyyymmdd,start_timestamp,onehour_later_timestamp,"REGFAILURE")


        if isCompress:
            compress(f"./output/{args.customerid}_{args.site}/{yyyymmdd}")
            subprocess.run([
                "rclone", "move",
                f"./output/{args.customerid}_{args.site}/",
                f"grive:ngwaf_request_analysis/output/{args.customerid}_{args.site}/"
            ], check=True)

            isCompress = False

        start_unix_ts = onehour_later_unix_ts

    logging.basicConfig("done")
    exit(1)


def auth():
    # Build the cookie dictionary from CLI arguments
    ds = args.ds
    VouchCookie = args.VouchCookie

    if ds and VouchCookie:
        print("[*] Using `dstoken` and `duo` from environment variables")
        cookies = {"dstoken": ds, "VouchCookie": VouchCookie}

    return cookies


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Downloads the files"
    )
    parser.add_argument('-c', '--customerid', required=True,
                        help="Corp to generate report for")
    parser.add_argument('-s', '--site', required=True,
                        help="Site list to generate report for")
    parser.add_argument('-a', '--apitoken', required=True,
                        help="apitoken")
    parser.add_argument(
        '--start', help="start time")
    parser.add_argument(
        '--end', help="end time")
    parser.add_argument(
        '--query_block', help="query_block")
    parser.add_argument(
        '--query_allow', help="query_allow", type=str)

    args = parser.parse_args()
    main()