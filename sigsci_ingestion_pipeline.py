"""
This script builds a SIEM-like dataset from Signal Sciences (NGWAF) exports.

Main responsibilities:
- Download archived NDJSON logs from remote storage (rclone)
- Decompress .tar.zst archives
- Normalize and enrich data via Elasticsearch ingest pipelines
- Create indices and mappings if they do not exist
- Enrich logs with:
    - attack signals
    - anomaly signals
    - ASN data
    - WAF rule metadata (via enrich policy)
- Bulk index all data into Elasticsearch

This allows WAF logs to be analyzed in Kibana as structured SIEM data.
"""

import tarfile
import zstandard as zstd
from pathlib import Path
import argparse
import subprocess
import json
import requests
from datetime import datetime, timedelta,timezone

# Elasticsearch bulk endpoint (NDJSON format)
ES_URL = "http://localhost:9200/_bulk?refresh=true"

headers = {
    "Content-Type": "application/x-ndjson",
}

# --------------------------------------------------
# Index definitions
# --------------------------------------------------

# Request index (main dataset)
# Includes nested headers and ASN structure
index_body = {
    "settings": {
        "index.default_pipeline": "sigsci_main_requests"
    },
    "mappings": {
        "properties": {
            "headersIn": {
                "type": "nested",
                "properties": {
                    "name": {"type": "keyword"},
                    "value": {"type": "keyword"}
                }
            },
            "headersOut": {
                "type": "nested",
                "properties": {
                    "name": {"type": "keyword"},
                    "value": {"type": "keyword"}
                }
            },
            "remote_ip": {
                "type": "ip"
            },
            "client": {
                "properties": {
                    "as": {
                        "properties": {
                            "number": {"type": "keyword"},
                            "organization": {
                                "properties": {
                                    "name": {"type": "keyword"}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

# Event index (flag events)
index_body_events = {
    "settings": {
        "index.default_pipeline": "sigsci_main_event"
    },
    "mappings": {
        "properties": {
            "sample_request.remote_ip": {
                "type": "ip"
            },
            "client": {
                "properties": {
                    "as": {
                        "properties": {
                            "number": {"type": "keyword"},
                            "organization": {
                                "properties": {
                                    "name": {"type": "keyword"}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

index_body_timeseries = {
    "mappings": {
        "properties": {
        "signals.id": {
          "type": "text",
          "fields": {
            "keyword": {
              "type": "keyword",
              "ignore_above": 256
            }
          }
        }
    }
}
}

# WAF rule index (used for enrich policy)
index_body_wafrule = {
  "mappings": {
    "properties": {
      "id": { "type": "keyword" },
      "reason": { "type": "keyword" },
      "type": { "type": "keyword" },
      "signal": { "type": "keyword" },
      "enabled": { "type": "boolean" }
    }
  }
}

sigsci_tags_join = {
  "description": "Build joined tag summary from tags[].type and tags[].value",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
if (ctx.containsKey('signals') && ctx.signals != null) {

    StringBuilder sb = new StringBuilder();

    for (def signal : ctx.signals) {
        if (signal == null) continue;

        def t = (signal.containsKey('id') && signal.id != null)
            ? signal.id.toString()
            : '';

        def v = (signal.containsKey('value') && signal.value != null)
            ? signal.value.toString()
            : '';

        if (sb.length() > 0) {
            sb.append(' | ');
        }

        sb.append('[').append(t).append('] ').append(v);
    }

    if (sb.length() > 0) {
        ctx.signals_joined = sb.toString();
    }
}
        """
      }
    }
  ]
}


verified_bot_segment = {
  "description": "Extract VERIFIED-BOT segment (prefer subtype)",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('signals_joined') && ctx.signals_joined != null) {

            String s = ctx.signals_joined.toString();

            int idx = s.indexOf('[VERIFIED-BOT.');

            if (idx < 0) {
              idx = s.indexOf('[VERIFIED-BOT]');
            }

            if (idx >= 0) {

              int nextPipe = s.indexOf(' | ', idx);

              if (nextPipe > idx) {
                ctx.verified_bot = s.substring(idx, nextPipe);
              } else {
                ctx.verified_bot = s.substring(idx);
              }

            }

          }
        """
      }
    }
  ]
}

suspected_bot_segment = {
  "description": "Extract SUSPECTED-BOT segment (prefer subtype)",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('signals_joined') && ctx.signals_joined != null) {

            String s = ctx.signals_joined.toString();

            int idx = s.indexOf('[SUSPECTED-BOT.');

            if (idx < 0) {
              idx = s.indexOf('[SUSPECTED-BOT]');
            }

            if (idx >= 0) {

              int nextPipe = s.indexOf(' | ', idx);

              if (nextPipe > idx) {
                ctx.suspected_bot = s.substring(idx, nextPipe);
              } else {
                ctx.suspected_bot = s.substring(idx);
              }

            }

          }
        """
      }
    }
  ]
}


suspected_bad_bot_segment = {
  "description": "Extract SUSPECTED-BAD-BOT segment (prefer subtype)",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('signals_joined') && ctx.signals_joined != null) {

            String s = ctx.signals_joined.toString();

            int idx = s.indexOf('[SUSPECTED-BAD-BOT.');

            if (idx < 0) {
              idx = s.indexOf('[SUSPECTED-BAD-BOT]');
            }

            if (idx >= 0) {

              int nextPipe = s.indexOf(' | ', idx);

              if (nextPipe > idx) {
                ctx.suspected_bad_bot = s.substring(idx, nextPipe);
              } else {
                ctx.suspected_bad_bot = s.substring(idx);
              }

            }

          }
        """
      }
    }
  ]
}

block_rule = {
  "description": "Create a block rule",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
                boolean hasRateLimit = false;
                boolean hasFramework = false;
                boolean hasBlocktag = false;
                String frameworkValue = null;
                String rateLimitValue = null;

                if (ctx.signals != null) {
                  for (def signal : ctx.signals) {
                    if (signal == null) continue;
                
                    def id = signal.id != null ? signal.id.toString().toLowerCase() : null;
                    def detector = signal.detector != null ? signal.detector.toString() : null;
                

                    if (id == "blocked") {
                      hasBlocktag = true;
                    }

                    if (id == "rate-limit") {
                      hasRateLimit = true;
                      rateLimitValue = detector;
                    }
                    
                    if (detector != null ) {
                      hasFramework = true;
                      frameworkValue = detector;
                    }
                  }
                }
  
                if (hasBlocktag){
                  if (hasRateLimit) {
                    ctx.block_label = rateLimitValue.toLowerCase();
                  } else if (hasFramework) {
                    ctx.block_label = frameworkValue.toLowerCase();
                  }
                }
                """
      }
    }
  ]
}

create_method_path = {
  "description": "Create method_path from method and path",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('method') && ctx.containsKey('path') 
              && ctx.method != null && ctx.path != null) {

            ctx.method_path = ctx.method + " " + ctx.path;

          }
        """
      }
    }
  ]
}

extract_attack_signal = {
  "description": "Extract attack signals from signals_joined",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('signals_joined') && ctx.signals_joined != null) {

            String s = ctx.signals_joined.toString();
            ctx.attacksignal = new ArrayList();

            String[] parts = s.splitOnToken(" | ");

            for (String p : parts) {
              if (p.startsWith("[SQLI]") ||
                  p.startsWith("[XSS]") ||
                  p.startsWith("[TRAVERSAL]") ||
                  p.startsWith("[LOG4J-JNDI]") ||
                  p.startsWith("[AWS-SSRF]") ||
                  p.startsWith("[USERAGENT]") ||
                  p.startsWith("[BACKDOOR]") ||
                  p.startsWith("[CMDEXE]")) {

                ctx.attacksignal.add(p);
              }
            }

          }
        """
      }
    }
  ]
}

extract_anomaly_signal = {
  "description": "Extract anomaly signals from signals_joined",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('signals_joined') && ctx.signals_joined != null) {

            String s = ctx.signals_joined.toString();
            ctx.anomalysignal = new ArrayList();

            String[] parts = s.splitOnToken(" | ");

            for (String p : parts) {
              if (p.startsWith("[ABNORMALPATH]") ||
                  p.startsWith("[API-SPEC-MISMATCH]") ||
                  p.startsWith("[BHH]") ||
                  p.startsWith("[CODEINJECTION]") ||
                  p.startsWith("[COMPRESSED]") ||
                  p.startsWith("[DATACENTER]") ||
                  p.startsWith("[DOUBLEENCODING]") ||
                  p.startsWith("[DECEPTION]") ||
                  p.startsWith("[FASTLY-UNKNOWN-BACKEND]") ||
                  p.startsWith("[FAIL-OPEN]") ||
                  p.startsWith("[FORCEFULBROWSING]") ||
                  p.startsWith("[GRAPHQL-API]") ||
                  p.startsWith("[GRAPHQL-DUPLICATE-VARIABLES]") ||
                  p.startsWith("[GRAPHQL-DEPTH]") ||
                  p.startsWith("[GRAPHQL-MISSING-REQUIRED-OPERATION-NAME]") ||
                  p.startsWith("[GRAPHQL-SYNTAX]") ||
                  p.startsWith("[GRAPHQL-UNDEFINED-VARIABLES]") ||
                  p.startsWith("[HTTP403]") ||
                  p.startsWith("[HTTP404]") ||
                  p.startsWith("[HTTP429]") ||
                  p.startsWith("[HTTP4XX]") ||
                  p.startsWith("[HTTP500]") ||
                  p.startsWith("[HTTP503]") ||
                  p.startsWith("[HTTP5XX]") ||
                  p.startsWith("[RESPONSESPLIT]") ||
                  p.startsWith("[INSECURE-AUTH]") ||
                  p.startsWith("[NOTUTF8]") ||
                  p.startsWith("[MALFORMED-DATA]") ||
                  p.startsWith("[SANS]") ||
                  p.startsWith("[SIGSCI-IP]") ||
                  p.startsWith("[SITE-FLAGGED-IP]") ||
                  p.startsWith("[TORNODE]") ||
                  p.startsWith("[NO-CONTENT-TYPE]") ||
                  p.startsWith("[NOUA]") ||
                  p.startsWith("[NULLBYTE]") ||
                  p.startsWith("[OOB-DOMAIN]") ||
                  p.startsWith("[PRIVATEFILE]") ||
                  p.startsWith("[rate-limit]") ||
                  p.startsWith("[SCANNER]") ||
                  p.startsWith("[IMPOSTOR]")) {
                ctx.anomalysignal.add(p);
              }
            }

          }
        """
      }
    }
  ]
}

create_ip_country = {
  "description": "Create combined IP and country field",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('remote_ip') && ctx.remote_ip != null &&
              ctx.containsKey('country') && ctx.country != null) {
            ctx.ip_country = ctx.remote_ip.toString() + " / " + ctx.country.toString();
          }
        """
      }
    }
  ]
}

asn_lookup = {
  "description": "asnlookup",
    "processors": [
      {
        "geoip": {
          "field": "remote_ip",
          "target_field": "client.as",
          "database_file": "GeoLite2-ASN.mmdb",
          "properties": [
            "asn",
            "organization_name"
          ],
          "ignore_missing": True
        }
      },
      {
        "convert": {
          "if": "ctx.client != null && ctx.client.as != null && ctx.client.as.asn != null",
          "field": "client.as.asn",
          "type": "string",
          "ignore_missing": True
        }
      },
      {
        "rename": {
          "if": "ctx.client != null && ctx.client.as != null && ctx.client.as.asn != null",
          "field": "client.as.asn",
          "target_field": "client.as.number",
          "ignore_missing": True
        }
      },
      {
        "rename": {
          "if": "ctx.client != null && ctx.client.as != null && ctx.client.as.organization_name != null",
          "field": "client.as.organization_name",
          "target_field": "client.as.organization.name",
          "ignore_missing": True
        }
      }
    ]
}

headersin_nested = {
  "processors": [
    {
      "script": {
        "source": """
        if (ctx.headersIn != null) {
          def out = [];
          for (def h : ctx.headersIn) {
            if (h.length == 2) {
              out.add([
                "name": h[0],
                "value": h[1]
              ]);
            }
          }
          ctx.headersIn = out;
        }
        """
      }
    }
  ]
}


headersout_nested = {
  "processors": [
    {
      "script": {
        "source": """
        if (ctx.headersOut != null) {
          def out = [];
          for (def h : ctx.headersOut) {
            if (h.length == 2) {
              out.add([
                "name": h[0],
                "value": h[1]
              ]);
            }
          }
          ctx.headersOut = out;
        }
        """
      }
    }
  ]
}

create_ip_country_event = {
  "description": "Create combined IP and country field",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('sample_request.remote_ip') && ctx.sample_request.remote_ip != null &&
              ctx.containsKey('sample_request.country') && ctx.sample_request.country != null) {
            ctx.ip_country = ctx.sample_request.remote_ip.toString() + " / " + ctx.sample_request.country.toString();
          }
        """
      }
    }
  ]
}

sigsci_main_requests = {
  "description": "Main SigSci pipeline",
  "processors": [
    {
      "pipeline": {
        "name": "sigsci_tags_join"
      }
    },
    {
      "pipeline": {
        "name": "verified_bot_segment"
      }
    },
        {
      "pipeline": {
        "name": "suspected_bot_segment"
      }
    },{
      "pipeline": {
        "name": "suspected_bad_bot_segment"
      }
    },{
      "pipeline": {
        "name": "create_method_path"
      }
    },{
      "pipeline": {
        "name": "extract_attack_signal"
      }
    },{
      "pipeline": {
        "name": "extract_anomaly_signal"
      }
    },{
      "pipeline": {
        "name": "create_ip_country"
      }
    },{
      "pipeline": {
        "name": "headersin_nested"
      }
    },{
      "pipeline": {
        "name": "headersout_nested"
      }
    },{
      "pipeline": {
        "name": "asn_lookup"
      }
    },{
      "pipeline": {
        "name": "block_rule"
      }
    },{
      "pipeline": {
        "name": "block_label_lookup"
      }
    }
  ]
}

create_method_path_event = {
  "description": "Create method_path from method and path",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('sample_request.method') && ctx.containsKey('sample_request.path') && ctx.containsKey('sample_request.serverHostname') && ctx.sample_request.method != null && ctx.sample_request.path != null && ctx.sample_request.serverHostname != null) {
            ctx.method_path = ctx.sample_request.method + " " + ctx.sample_request.serverHostname + ctx.sample_request.path;

          }
        """
      }
    }
  ]
}

reasons_to_string_event = {
  "processors": [
    {
      "script": {
        "source": """
          if (ctx.containsKey('reasons') && ctx.reasons != null && ctx.reasons instanceof List) {
            def parts = new ArrayList();
            for (reason in ctx.reasons) {
              if (reason == null) continue;

              def signal = reason.containsKey('signal_id') ? reason.signal_id : 'unknown';
              def count = reason.containsKey('count') ? reason.count : 0;

              parts.add(signal + "(" + count + ")");
            }
            ctx.reasons = String.join(", ", parts);
          }
        """
      }
    }
  ]
}

create_ip_country_event = {
  "description": "Create combined IP and country field",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "source": """
          if (ctx.containsKey('sample_request') &&
              ctx.sample_request != null &&
              ctx.sample_request.containsKey('remote_ip') &&
              ctx.sample_request.containsKey('country') &&
              ctx.sample_request.remote_ip != null &&
              ctx.sample_request.country != null) {
            ctx.ip_country = ctx.sample_request.remote_ip.toString() + " / " + ctx.sample_request.country.toString();
          }
        """
      }
    }
  ]
}

asn_lookup_event = {
  "description": "asnlookup",
    "processors": [
      {
        "geoip": {
          "field": "sample_request.remote_ip",
          "target_field": "client.as",
          "database_file": "GeoLite2-ASN.mmdb",
          "properties": [
            "asn",
            "organization_name"
          ],
          "ignore_missing": True
        }
      },
      {
        "convert": {
          "if": "ctx.client != null && ctx.client.as != null && ctx.client.as.asn != null",
          "field": "client.as.asn",
          "type": "string",
          "ignore_missing": True
        }
      },
      {
        "rename": {
          "if": "ctx.client != null && ctx.client.as != null && ctx.client.as.asn != null",
          "field": "client.as.asn",
          "target_field": "client.as.number",
          "ignore_missing": True
        }
      },
      {
        "rename": {
          "if": "ctx.client != null && ctx.client.as != null && ctx.client.as.organization_name != null",
          "field": "client.as.organization_name",
          "target_field": "client.as.organization.name",
          "ignore_missing": True
        }
      }
    ]
}

sigsci_main_event = {
  "description": "Main SigSci pipeline",
  "processors": [
    {
      "pipeline": {
        "name": "create_method_path_event"
      }
    },{
      "pipeline": {
        "name": "create_ip_country_event"
      }
    },{
      "pipeline": {
        "name": "asn_lookup_event"
      }
    },{
      "pipeline": {
        "name": "reasons_to_string_event"
      }
    }

  ]
}




def ensure_index(INDEX_NAME_REQUESTS,INDEX_NAME_EVENTS,INDEX_NAME_TIMESERIES,INDEX_NAME_WAFRULE):
    r = requests.head(f"http://localhost:9200/" + INDEX_NAME_REQUESTS)

    if r.status_code == 404:
        print("Index not found, creating...")

        index_body["settings"]["index.default_pipeline"] = "sigsci_main_requests-" + f"{args.customerid}_{args.site}"

        r = requests.put(f"http://localhost:9200/" + INDEX_NAME_REQUESTS, json=index_body)
        r.raise_for_status()
        print("Index created")
    else:
        print("Index already exists")

    r = requests.head(f"http://localhost:9200/" + INDEX_NAME_EVENTS)

    if r.status_code == 404:
        print("Index event not found, creating...")
        r = requests.put(f"http://localhost:9200/" + INDEX_NAME_EVENTS, json=index_body_events)
        r.raise_for_status()
        print("Index event created")
    else:
        print("Index event already exists")

    r = requests.head(f"http://localhost:9200/" + INDEX_NAME_TIMESERIES)

    if r.status_code == 404:
        print("Index timeseries not found, creating...")
        r = requests.put(f"http://localhost:9200/" + INDEX_NAME_TIMESERIES,json=index_body_timeseries)
        r.raise_for_status()
        print("Index timeseries created")
    else:
        print("Index tiemseries already exists")

    r = requests.head(f"http://localhost:9200/" + INDEX_NAME_WAFRULE)

    if r.status_code == 404:
        print("Index wafrule not found, creating...")
        r = requests.put(f"http://localhost:9200/" + INDEX_NAME_WAFRULE,json=index_body_wafrule)
        r.raise_for_status()
        print("Index wafrule created")
    else:
        print("Index wafrule already exists")

def ensure_ingest_pipeline(INDEX_NAME_WAFRULE):
    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/sigsci_tags_join")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/sigsci_tags_join", json=sigsci_tags_join)
        r.raise_for_status()
        print("Ingest pipeline > sigsci_tags_join created")
    else:
        print("Ingest pipeline > sigsci_tags_join already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/sigsci_tags_join")


    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/sigsci_main_requests-" + f"{args.customerid}_{args.site}")

    for p in sigsci_main_requests["processors"]:
        if p.get("pipeline", {}).get("name") == "block_label_lookup":
            p["pipeline"]["name"] = INDEX_NAME_WAFRULE

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/sigsci_main_requests-" + f"{args.customerid}_{args.site}", json=sigsci_main_requests)
        r.raise_for_status()
        print("Ingest pipeline > sigsci_main_requests created")
    else:
        print("Ingest pipeline > sigsci_main_requests already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/verified_bot_segment")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/verified_bot_segment", json=verified_bot_segment)
        r.raise_for_status()
        print("Ingest pipeline > verified_bot_segment created")
    else:
        print("Ingest pipeline > verified_bot_segment already exists")


    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/suspected_bot_segment")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/suspected_bot_segment", json=suspected_bot_segment)
        r.raise_for_status()
        print("Ingest pipeline > suspected_bot_segment created")
    else:
        print("Ingest pipeline > suspected_bot_segment already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/suspected_bad_bot_segment")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/suspected_bad_bot_segment", json=suspected_bad_bot_segment)
        r.raise_for_status()
        print("Ingest pipeline > suspected_bad_bot_segment created")
    else:
        print("Ingest pipeline > suspected_bad_bot_segment already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/create_method_path")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/create_method_path", json=create_method_path)
        r.raise_for_status()
        print("Ingest pipeline > create_method_path created")
    else:
        print("Ingest pipeline > create_method_path already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/extract_attack_signal")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/extract_attack_signal", json=extract_attack_signal)
        r.raise_for_status()
        print("Ingest pipeline > extract_attack_signal created")
    else:
        print("Ingest pipeline > extract_attack_signal already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/extract_anomaly_signal")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/extract_anomaly_signal", json=extract_anomaly_signal)
        r.raise_for_status()
        print("Ingest pipeline > extract_anomaly_signal created")
    else:
        print("Ingest pipeline > extract_anomaly_signal already exists")


    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/extract_anomaly_signal")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/extract_anomaly_signal", json=extract_anomaly_signal)
        r.raise_for_status()
        print("Ingest pipeline > extract_anomaly_signal created")
    else:
        print("Ingest pipeline > extract_anomaly_signal already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/create_ip_country")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/create_ip_country", json=create_ip_country)
        r.raise_for_status()
        print("Ingest pipeline > create_ip_country created")
    else:
        print("Ingest pipeline > create_ip_country already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/create_ip_country")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/create_ip_country", json=create_ip_country)
        r.raise_for_status()
        print("Ingest pipeline > create_ip_country created")
    else:
        print("Ingest pipeline > create_ip_country already exists")


    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/asn_lookup")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/asn_lookup", json=asn_lookup)
        r.raise_for_status()
        print("Ingest pipeline > asn_lookup created")
    else:
        print("Ingest pipeline > asn_lookup already exists")


    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/headersin_nested")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/headersin_nested", json=headersin_nested)
        r.raise_for_status()
        print("Ingest pipeline > headersin_nested created")
    else:
        print("Ingest pipeline > headersin_nested already exists")


    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/headersout_nested")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/headersout_nested", json=headersout_nested)
        r.raise_for_status()
        print("Ingest pipeline > headersout_nested created")
    else:
        print("Ingest pipeline > headersout_nested already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/block_rule")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/block_rule", json=block_rule)
        r.raise_for_status()
        print("Ingest pipeline > block_rule created")
    else:
        print("Ingest pipeline > block_rule already exists")


    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/create_ip_country_event")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/create_ip_country_event", json=create_ip_country_event)
        r.raise_for_status()
        print("Ingest pipeline > create_ip_country_event created")
    else:
        print("Ingest pipeline > create_ip_country_event already exists")


    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/create_method_path_event")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/create_method_path_event", json=create_method_path_event)
        r.raise_for_status()
        print("Ingest pipeline > create_method_path_event created")
    else:
        print("Ingest pipeline > create_method_path_event already exists")



    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/create_ip_country_event")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/create_ip_country_event", json=create_ip_country_event)
        r.raise_for_status()
        print("Ingest pipeline > create_ip_country_event created")
    else:
        print("Ingest pipeline > create_ip_country_event already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/asn_lookup_event")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/asn_lookup_event", json=asn_lookup_event)
        r.raise_for_status()
        print("Ingest pipeline > asn_lookup_event created")
    else:
        print("Ingest pipeline > asn_lookup_event already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/sigsci_main_event")

    if r.status_code == 404:
        print("sigsci_main_event not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/sigsci_main_event", json=sigsci_main_event)
        r.raise_for_status()
        print("Ingest pipeline > sigsci_main_event created")
    else:
        print("Ingest pipeline > sigsci_main_event already exists")

    r = requests.get(f"http://localhost:9200/" + "_ingest/pipeline/reasons_to_string_event")

    if r.status_code == 404:
        print("Index not found, creating...")
        r = requests.put(f"http://localhost:9200/" + "_ingest/pipeline/reasons_to_string_event", json=reasons_to_string_event)
        r.raise_for_status()
        print("Ingest pipeline > reasons_to_string_event created")
    else:
        print("Ingest pipeline > reasons_to_string_event already exists")



def send_bulk(lines):
    """
    Send NDJSON bulk request to Elasticsearch.
    Validates response and prints errors if any occur.
    """
    body = "\n".join(lines) + "\n"
    r = requests.post(ES_URL, headers=headers, data=body)
    r.raise_for_status()
    res = r.json()

    if res.get("errors"):
        for item in res.get("items", []):
            action = item.get("index") or item.get(
                "create") or item.get("update")
            if action and action.get("error"):
                print(json.dumps(action["error"],
                      indent=2, ensure_ascii=False))

        raise RuntimeError("Bulk indexing failed")
    print(f"indexed {len(res.get('items', []))} docs")

def send_bulk_timeseries(lines):
    """
    Bulk insert for timeseries (no strict error handling).
    """
    body = "\n".join(lines) + "\n"
    r = requests.post(
        ES_URL,
        headers={"Content-Type": "application/x-ndjson"},
        data=body,
    )

def main():

    INDEX_NAME_REQUESTS = f"{args.customerid}_{args.site}-requests"
    INDEX_NAME_EVENTS = f"{args.customerid}_{args.site}-events"
    INDEX_NAME_TIMESERIES = f"{args.customerid}_{args.site}-timeseries"
    INDEX_NAME_WAFRULE = f"{args.customerid}_{args.site}-wafrule"

    # Elasticsearch doesn't allow Uppercases. 

    INDEX_NAME_REQUESTS = INDEX_NAME_REQUESTS.lower()
    INDEX_NAME_EVENTS = INDEX_NAME_EVENTS.lower()
    INDEX_NAME_TIMESERIES = INDEX_NAME_TIMESERIES.lower()
    INDEX_NAME_WAFRULE = INDEX_NAME_WAFRULE.lower()

    ensure_index(INDEX_NAME_REQUESTS,INDEX_NAME_EVENTS,INDEX_NAME_TIMESERIES,INDEX_NAME_WAFRULE)
    ensure_ingest_pipeline(INDEX_NAME_WAFRULE)

    CHUNK = 200
    yyyymmdd_datetime = datetime.strptime(str(args.from_yyyymmdd), "%Y%m%d")

    to_yyyymmdd = datetime.strptime(str(args.to_yyyymmdd), "%Y%m%d")

    while to_yyyymmdd >= yyyymmdd_datetime:
        yyyymmdd = str(yyyymmdd_datetime.strftime("%Y%m%d"))

        subprocess.run([
            "rclone", "copy",
            f"grive:ngwaf_request_analysis/output/{args.customerid}_{args.site}/{yyyymmdd}.tar.zst",
            f"./downloads/{args.customerid}_{args.site}/",
        ], check=True)

        archive = Path(
            f"./downloads/{args.customerid}_{args.site}/{yyyymmdd}.tar.zst")
        out = Path(f"./downloads/{args.customerid}_{args.site}/{yyyymmdd}")
        out.mkdir(parents=True, exist_ok=True)

        STRIP = 3  # output / daiichisankyo-hc_prod / 20251130

        dctx = zstd.ZstdDecompressor()

        with archive.open("rb") as f:
            with dctx.stream_reader(f) as reader:
                with tarfile.open(fileobj=reader, mode="r|") as tar:
                    for member in tar:
                        if not member.isfile():
                            continue

                        parts = Path(member.name).parts
                        if len(parts) <= STRIP:
                            continue

                        member.name = str(Path(*parts[STRIP:]))
                        tar.extract(member, path=out)

        INPUT_DIR = Path(
            f"./downloads/{args.customerid}_{args.site}/" + str(yyyymmdd))


        for ndjson_file in sorted(INPUT_DIR.glob("*_waf_rule.ndjson")):
            if ndjson_file.name.startswith("._"):
                continue

            with ndjson_file.open("r", encoding="utf-8") as f:

              for line in f:
                  doc = json.loads(line)
                  payload = {
                      "id": doc["id"],
                      "reason": doc.get("description"),
                      "type": doc.get("type"),
                      "signal": doc.get("signal"),
                      "enabled": doc.get("enabled"),
                  }

                  r = requests.put(
                      f"http://localhost:9200/" + f"{INDEX_NAME_WAFRULE}/_doc/{doc['id']}",
                      json=payload,
                  )
                  r.raise_for_status()

        r = requests.put(
            f"http://localhost:9200/" + f"{INDEX_NAME_WAFRULE}/_doc/framework",
            json={
                      "id": "framework",
                      "reason": "Attack threshold breached"},
        )
        r.raise_for_status()

        r = requests.put(f"http://localhost:9200/" + "_enrich/policy/" + f"{INDEX_NAME_WAFRULE}",json={
        "match": {
            "indices": INDEX_NAME_WAFRULE,
            "match_field": "id",
            "enrich_fields": ["reason", "type", "signal", "enabled"]
        }
    }
)
        r = requests.post(f"http://localhost:9200/{INDEX_NAME_WAFRULE}/_refresh")

        block_label_lookup = {
  "description": "Enrich logs with rule reason by id",
  "processors": [
    {
      "enrich": {
        "policy_name": f"{INDEX_NAME_WAFRULE}",
        "field": "block_label",
        "target_field": "rule_lookup",
        "ignore_missing": True,
        "max_matches": 1
      }
    },
    {
      "set": {
        "if": "ctx.rule_lookup != null && ctx.rule_lookup.reason != null",
        "field": "rule_reason",
        "value": "{{{rule_lookup.reason}}}"
      }
    },
    {
      "set": {
        "if": "ctx.rule_lookup != null && ctx.rule_lookup.type != null",
        "field": "rule_type",
        "value": "{{{rule_lookup.type}}}"
      }
    },
    {
      "set": {
        "if": "ctx.rule_lookup != null && ctx.rule_lookup.signal != null",
        "field": "rule_signal",
        "value": "{{{rule_lookup.signal}}}"
      }
    },
    {
      "remove": {
        "field": "rule_lookup",
        "ignore_missing": True
      }
    }
  ]
}


        requests.put(
            f"http://localhost:9200/_enrich/policy/{INDEX_NAME_WAFRULE}/_execute"
        )

        r = requests.put(f"http://localhost:9200/" + f"_ingest/pipeline/{INDEX_NAME_WAFRULE}", json=block_label_lookup)
        r.raise_for_status()
        print("Ingest pipeline > block_label_lookup created")



        for ndjson_file in sorted(INPUT_DIR.glob("*.ndjson")):
            if ndjson_file.name.startswith("._"):
                continue
            if ndjson_file.name.endswith(("_allow.ndjson", "_block.ndjson")):
                print(f"processing {ndjson_file}")

                bulk_lines = []

                with ndjson_file.open("r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue

                        doc = json.loads(line)
                        doc_id = doc.get("id")
                        if not doc_id:
                            continue

                        bulk_lines.append(
                            json.dumps(
                                {"index": {"_index": INDEX_NAME_REQUESTS, "_id": doc_id}})
                        )
                        bulk_lines.append(json.dumps(doc, ensure_ascii=False))
                        if len(bulk_lines) >= CHUNK * 2:
                            send_bulk(bulk_lines)
                            bulk_lines = []
                if bulk_lines:
                    send_bulk(bulk_lines)
            if ndjson_file.name.endswith(("_flag.ndjson")):

                print(f"processing {ndjson_file}")

                bulk_lines = []

                with ndjson_file.open("r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue

                        doc = json.loads(line)
                        doc_id = doc.get("id")
                        if not doc_id:
                            continue

                        bulk_lines.append(
                            json.dumps(
                                {"index": {"_index": INDEX_NAME_EVENTS, "_id": doc_id}})
                        )
                        bulk_lines.append(json.dumps(doc, ensure_ascii=False))
                        if len(bulk_lines) >= CHUNK * 2:
                            send_bulk(bulk_lines)
                            bulk_lines = []
                if bulk_lines:
                    send_bulk(bulk_lines)

            if ndjson_file.name.endswith(("_timeseries.ndjson")):
                docs = []
                base = 60
                print(f"processing {ndjson_file}")
                bulk_lines = []

                with ndjson_file.open("r", encoding="utf-8") as f:
                    for line in f:
                        obj = json.loads(line)

                        ts = obj.get("timestamp")
                        if not ts:
                            continue

                        for k, v in obj.items():
                            if k == "timestamp":
                                continue

                            doc = {
                                "timestamp": ts,
                                "signals": {
                                    "id": k
                                },
                                "value": v,
                            }

                            docs.append(json.dumps({
                                "index": {"_index": INDEX_NAME_TIMESERIES}
                            }, ensure_ascii=False))
                            docs.append(json.dumps(doc, ensure_ascii=False))

                            if len(docs) >= CHUNK * 2:
                                send_bulk_timeseries(docs)
                                docs = []
                if docs:
                    send_bulk_timeseries(docs)

        yyyymmdd_datetime += timedelta(days=1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Downlads the files")
    parser.add_argument('-c', '--customerid', required=True,
                        help="Corp to generate report for")
    parser.add_argument('-s', '--site', required=True,
                        help="Site list to generate report for")
    parser.add_argument('-f', '--from_yyyymmdd', required=True,
                        help="from")
    parser.add_argument('-t', '--to_yyyymmdd', required=True,
                        help="to")

    args = parser.parse_args()

    main()
