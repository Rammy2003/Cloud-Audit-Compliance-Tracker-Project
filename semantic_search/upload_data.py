"""
✅ FINAL VERSION — upload_data.py
Uploads rules.json to Azure Cognitive Search with Azure OpenAI embeddings.
Works with azure-search-documents==11.7.0b1 and Key Vault integration.
"""

import os
import json
import uuid
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.core.credentials import AzureKeyCredential
from azure.search.documents import SearchClient
from openai import AzureOpenAI

# -------------------------------------------------------------------
# 🔐 1️⃣ Load secrets from Azure Key Vault
# -------------------------------------------------------------------
KEY_VAULT_URL = "https://kv-cloud-audit.vault.azure.net/"
credential = DefaultAzureCredential()
kv_client = SecretClient(vault_url=KEY_VAULT_URL, credential=credential)

print("🔐 Connecting to Azure Key Vault...")

try:
    search_endpoint = kv_client.get_secret("search-endpoint").value
    search_key = kv_client.get_secret("search-key").value
    openai_endpoint = kv_client.get_secret("openai-endpoint").value
    openai_key = kv_client.get_secret("openai-key").value
    index_name = "cloud-audit-rules"

    print("✅ Successfully fetched all secrets from Key Vault.")
except Exception as e:
    raise RuntimeError(f"❌ Failed to fetch secrets: {e}")

# -------------------------------------------------------------------
# 🔗 2️⃣ Initialize Azure Clients
# -------------------------------------------------------------------
search_client = SearchClient(
    endpoint=search_endpoint,
    index_name=index_name,
    credential=AzureKeyCredential(search_key)
)

openai_client = AzureOpenAI(
    azure_endpoint=openai_endpoint,
    api_key=openai_key,
    api_version="2024-02-01"
)

# -------------------------------------------------------------------
# 🧠 3️⃣ Embedding Function
# -------------------------------------------------------------------
def get_embedding(text: str):
    """Generate embedding using Azure OpenAI."""
    try:
        response = openai_client.embeddings.create(
            model="text-embedding-3-small",
            input=text
        )
        # Return as a flat list of floats
        return [float(x) for x in response.data[0].embedding]
    except Exception as e:
        raise RuntimeError(f"❌ Failed to generate embedding: {e}")

# -------------------------------------------------------------------
# 📘 4️⃣ Load Rules from JSON File
# -------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_PATH = os.path.join(BASE_DIR, "rules.json")

if not os.path.exists(RULES_PATH):
    raise FileNotFoundError(f"❌ Could not find rules.json at: {RULES_PATH}")

print(f"📘 Loading rules from: {RULES_PATH}")

try:
    with open(RULES_PATH, "r", encoding="utf-8") as f:
        rules = json.load(f)
    print(f"✅ Loaded {len(rules)} rules from rules.json.")
except Exception as e:
    raise RuntimeError(f"❌ Failed to read rules.json: {e}")

# -------------------------------------------------------------------
# 🧾 5️⃣ Prepare Documents for Upload
# -------------------------------------------------------------------
docs = []

for rule in rules:
    combined_text = f"{rule.get('title', '')} {rule.get('description', '')} {rule.get('evaluation_query', '')}"
    embedding = get_embedding(combined_text)

    # ✅ Flatten nested lists if any
    if isinstance(embedding[0], list):
        embedding = embedding[0]

    # ✅ Ensure resource_types is always a list of strings
    resource_types = rule.get("resource_types", [])
    if isinstance(resource_types, str):
        resource_types = [resource_types]
    elif not isinstance(resource_types, list):
        resource_types = []

    doc = {
        "id": str(uuid.uuid4()),
        "rule_id": rule.get("rule_id", ""),
        "title": rule.get("title", ""),
        "description": rule.get("description", ""),
        "severity": rule.get("severity", ""),
        "resource_types": resource_types,
        "embedding": embedding
    }

    docs.append(doc)

print(f"📦 Prepared {len(docs)} rule documents for upload...")

# -------------------------------------------------------------------
# ☁️ 6️⃣ Upload to Azure Cognitive Search
# -------------------------------------------------------------------
try:
    results = search_client.upload_documents(documents=docs)
    success_count = sum(1 for r in results if r.succeeded)
    print(f"✅ Uploaded {success_count}/{len(docs)} documents successfully to index '{index_name}'.")
except Exception as e:
    raise RuntimeError(f"❌ Upload failed: {e}")
