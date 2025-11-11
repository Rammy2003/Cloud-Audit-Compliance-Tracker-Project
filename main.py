import os, sys
# ensure the project root (where main.py lives) is in sys.path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))


from fastapi import FastAPI
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.mgmt.resourcegraph import ResourceGraphClient
from azure.mgmt.resourcegraph.models import QueryRequest
from azure.cosmos import CosmosClient, PartitionKey
from azure.storage.blob import BlobServiceClient
from azure.servicebus import ServiceBusClient, ServiceBusMessage
import json, uuid, datetime, traceback
from logger_setup import get_logger
from semantic_search.query_search import search_semantic


# -------------------------------------------------------------------
# 1️⃣ FASTAPI APP
# -------------------------------------------------------------------
app = FastAPI(title="Cloud Audit API", version="3.0")

# -------------------------------------------------------------------
# 2️⃣ LOAD CONFIG SECURELY FROM KEY VAULT
# -------------------------------------------------------------------
KEY_VAULT_URL = "https://kv-cloud-audit.vault.azure.net/"   # 👈 your vault name

credential = DefaultAzureCredential()
kv_client = SecretClient(vault_url=KEY_VAULT_URL, credential=credential)

def get_secret(name: str) -> str:
    """Read secret value from Key Vault"""
    try:
        return kv_client.get_secret(name).value
    except Exception as e:
        raise RuntimeError(f"Failed to get secret '{name}': {e}")

# Pull secrets
SUBSCRIPTION_ID       = get_secret("subscription-id")
COSMOS_URL            = get_secret("cosmos-url")
COSMOS_KEY            = get_secret("cosmos-key")
CONNECTION_STRING     = get_secret("connection-string")
SERVICEBUS_CONNECTION = get_secret("servicebus-connection")   # 👈 NEW
QUEUE_NAME            = "remediation-queue"                   # 👈 your queue name

# Static configuration
DATABASE_NAME            = "cloud-audit-db"
RULES_CONTAINER_NAME     = "rules"
FINDINGS_CONTAINER_NAME  = "findings"
REMEDIATIONS_CONTAINER_NAME = "remediations"
BLOB_CONTAINER_NAME      = "audit-archives"

print("✅ Configuration loaded securely from Key Vault.")
# -------------------------------------------------------------------
# 2.5️⃣ SETUP APPLICATION INSIGHTS LOGGER
# -------------------------------------------------------------------
logger = get_logger()
logger.info("✅ FastAPI started successfully.")
#from logger_setup import get_logger
logger = get_logger()
logger.error("CLOUDAUDIT-TEST: Query failed for rule RB-001 (Manual test for alert)")


# -------------------------------------------------------------------
# 3️⃣ INITIALIZE AZURE CLIENTS
# -------------------------------------------------------------------
rg_client = ResourceGraphClient(credential)
cosmos_client = CosmosClient(COSMOS_URL, credential=COSMOS_KEY)
db = cosmos_client.create_database_if_not_exists(DATABASE_NAME)

rules_container = db.create_container_if_not_exists(
    id=RULES_CONTAINER_NAME, partition_key=PartitionKey(path="/id"), offer_throughput=400
)
findings_container = db.create_container_if_not_exists(
    id=FINDINGS_CONTAINER_NAME, partition_key=PartitionKey(path="/rule_id"), offer_throughput=400
)
remediations_container = db.create_container_if_not_exists(
    id=REMEDIATIONS_CONTAINER_NAME, partition_key=PartitionKey(path="/finding_id"), offer_throughput=400
)

blob_service = BlobServiceClient.from_connection_string(CONNECTION_STRING)
try:
    blob_service.create_container(BLOB_CONTAINER_NAME)
except Exception:
    pass  # already exists

# Initialize Service Bus client
sb_client = ServiceBusClient.from_connection_string(conn_str=SERVICEBUS_CONNECTION, logging_enable=True)

# -------------------------------------------------------------------
# 4️⃣ HELPER FUNCTIONS
# -------------------------------------------------------------------
def archive_snapshot(rule_id: str, resource_name: str, payload: dict) -> str:
    """Upload JSON evidence snapshot to Blob Storage"""
    safe_name = resource_name.replace("/", "_").replace(" ", "_")
    blob_name = f"{rule_id}/{safe_name}-{uuid.uuid4().hex}.json"
    blob_client = blob_service.get_blob_client(container=BLOB_CONTAINER_NAME, blob=blob_name)
    blob_client.upload_blob(json.dumps(payload, default=str), overwrite=True)
    return f"https://{blob_service.account_name}.blob.core.windows.net/{BLOB_CONTAINER_NAME}/{blob_name}"

def make_finding_id(rule_id: str, name: str) -> str:
    return f"FND-{rule_id}-{name}-{uuid.uuid4().hex}"

# -------------------------------------------------------------------
# 5️⃣ API ENDPOINTS
# -------------------------------------------------------------------

@app.get("/resources")
async def get_resources():
    """Test: List top 10 Azure resources using Resource Graph"""
    try:
        query = "Resources | project name, type, location | limit 10"
        req = QueryRequest(subscriptions=[SUBSCRIPTION_ID], query=query)
        resp = rg_client.resources(req)
        return {"count": len(resp.data), "resources": resp.data}
    except Exception as e:
        return {"error": str(e)}

@app.get("/rules")
async def list_rules():
    """List all compliance rules currently stored in Cosmos DB"""
    items = list(rules_container.read_all_items())
    return {"count": len(items), "rules": items}

@app.post("/rules/load")
async def load_rules():
    """Load rules from local rules.json file into Cosmos DB"""
    try:
        with open("rules.json", "r", encoding="utf-8") as f:
            rules = json.load(f)
    except Exception as e:
        return {"error": f"Unable to open rules.json: {e}"}

    loaded, errors = 0, []
    for r in rules:
        try:
            if "id" not in r:
                r["id"] = r.get("rule_id") or str(uuid.uuid4())
            if "evaluation_query" not in r:
                raise ValueError("Missing evaluation_query")
            rules_container.upsert_item(r)
            loaded += 1
        except Exception as ex:
            errors.append({"rule": r.get("id"), "error": str(ex)})
    return {"message": f"{loaded} rules loaded", "errors": errors}

@app.post("/scan")
async def run_scan():
    """
    Executes each rule's evaluation_query in Azure Resource Graph,
    stores non-compliant resources in findings container,
    archives evidence JSON in Blob Storage,
    and sends remediation messages to Service Bus.
    """
    results = []
    try:
        rules = list(rules_container.read_all_items())
    except Exception as e:
        return {"error": f"Failed to read rules: {e}"}

    for rule in rules:
        rule_id = rule.get("id")
        query   = rule.get("evaluation_query")
        if not query:
            results.append({"rule_id": rule_id, "error": "No evaluation_query"})
            continue

        try:
            req  = QueryRequest(subscriptions=[SUBSCRIPTION_ID], query=query)
            resp = rg_client.resources(req)
            items = resp.data or []
        except Exception as e:
            results.append({"rule_id": rule_id, "error": f"Query failed: {e}"})
            continue

        count = 0
        for item in items:
            name = item.get("name") or item.get("id", "resource")
            resource_id = item.get("id", "unknown")
            snapshot = {
                "rule": rule,
                "resource": item,
                "timestamp": datetime.datetime.utcnow().isoformat() + "Z"
            }
            blob_url = archive_snapshot(rule_id, name, snapshot)
            finding = {
                "id": make_finding_id(rule_id, name),
                "rule_id": rule_id,
                "resource_id": resource_id,
                "resource_name": name,
                "status": "NonCompliant",
                "severity": rule.get("severity", "Medium"),
                "evidence_blob": blob_url,
                "timestamp": datetime.datetime.utcnow().isoformat() + "Z"
            }
            findings_container.upsert_item(finding)
            count += 1

            # 🔹 Send to Service Bus (instead of direct Logic App call)
            if rule.get("auto_remediate", False):
                try:
                    with sb_client:
                        sender = sb_client.get_queue_sender(queue_name=QUEUE_NAME)
                        message = ServiceBusMessage(json.dumps({
                            "finding_id": finding["id"],
                            "rule_id": rule_id,
                            "action": "disable_public_blob_access",
                            "resource_id": resource_id,
                            "evidence_blob": blob_url
                        }))
                        sender.send_messages(message)
                        logger.info(f"📨 Sent remediation message for {rule_id} to Service Bus")

                except Exception as e:
                    logger.error(f"⚠️ Failed to send message for {rule_id}: {e}")


        results.append({"rule_id": rule_id, "non_compliant_count": count})

    return {"scan_summary": results}

'''@app.post("/remediate")
async def remediate(finding_id: str):
    """Simple stub for future remediation integration"""
    remediation_id = f"REM-{uuid.uuid4().hex}"
    record = {
        "id": remediation_id,
        "finding_id": finding_id,
        "initiated_by": "user",
        "action": "remediation-playbook-triggered",
        "status": "Pending",
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z"
    }
    remediations_container.upsert_item(record)
    return {"message": "Remediation record created (stub)", "remediation_id": remediation_id}'''
@app.get("/remediations")
def list_remediations():
    try:
        items = list(remediations_container.query_items(
            query="SELECT * FROM c",
            enable_cross_partition_query=True
        ))
        return {"remediations": items}
    except Exception as e:
        return {"error": f"Failed to fetch remediations: {e}"}
    
    # -------------------------------------------------------------------
# 🔍 SEMANTIC SEARCH ENDPOINT
# -------------------------------------------------------------------

@app.get("/semantic_search")
async def semantic_search_api(query: str, top_k: int = 5):
    """
    Perform semantic search across compliance rules using embeddings.
    Example: /semantic_search?query=rules that prevent public blob access
    """
    try:
        results = search_semantic(query, top_k)
        return {
            "query": query,
            "results": results,
            "count": len(results)
        }
    except Exception as e:
        return {"error": str(e)}


# -------------------------------------------------------------------
# 6️⃣ START SERVER LOCALLY
# -------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
