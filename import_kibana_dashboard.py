import requests
import argparse

# Kibana base URL (local instance)
KIBANA = "http://localhost:5601"

def main():
    """
    Import a Kibana dashboard NDJSON file.

    Steps:
    - Read dashboard template file
    - Replace placeholder with corp_site index prefix
    - Upload to Kibana using Saved Objects API
    """

    # Load exported dashboard (NDJSON format)
    with open("kibana_dashboard/dashboard.ndjson", "r", encoding="utf-8") as f:
        content = f.read()

    # Elasticsearch doesn't allow Uppercases. 
    content = content.replace("{{NAME_REPLACE}}", f"{args.customerid}_{args.site}".lower())

    # Upload dashboard to Kibana
    # createNewCopies=true → avoid ID conflicts
    r = requests.post(
        f"{KIBANA}/api/saved_objects/_import?createNewCopies=true",
        headers={"kbn-xsrf": "true"},
        files={
            "file": ("dashboard.ndjson", content.encode("utf-8"), "application/ndjson")
        },
    )

    # Print result status (e.g., "OK", "Bad Request")
    print(r.reason)


if __name__ == "__main__":
    # CLI arguments
    parser = argparse.ArgumentParser(
        description="Downlads the files")
    parser.add_argument('-c', '--customerid', required=True,
                        help="Corp to generate report for")
    parser.add_argument('-s', '--site', required=True,
                        help="Site list to generate report for")
    args = parser.parse_args()

    main()
