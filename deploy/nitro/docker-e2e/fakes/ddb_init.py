"""Create the anchor table (hash key `vta_did`, S) in DynamoDB Local; idempotent."""
import json, os, sys, time, urllib.error, urllib.request

ENDPOINT = os.environ.get("DDB_ENDPOINT", "http://ddb:8000")
TABLE = sys.argv[1]
AUTH = "AWS4-HMAC-SHA256 Credential=test/20260101/ap-southeast-1/dynamodb/aws4_request, SignedHeaders=host, Signature=0"


def call(op, body):
    req = urllib.request.Request(ENDPOINT, json.dumps(body).encode(), {
        "X-Amz-Target": f"DynamoDB_20120810.{op}", "Content-Type": "application/x-amz-json-1.0",
        "Authorization": AUTH})
    return json.load(urllib.request.urlopen(req, timeout=5))


for _ in range(30):
    try:
        call("ListTables", {})
        break
    except (urllib.error.URLError, ConnectionError):
        time.sleep(1)
try:
    call("CreateTable", {"TableName": TABLE, "BillingMode": "PAY_PER_REQUEST",
                         "AttributeDefinitions": [{"AttributeName": "vta_did", "AttributeType": "S"}],
                         "KeySchema": [{"AttributeName": "vta_did", "KeyType": "HASH"}]})
    print(f"created {TABLE}")
except urllib.error.HTTPError as e:
    if b"ResourceInUseException" not in e.read():
        raise
    print(f"{TABLE} exists")
