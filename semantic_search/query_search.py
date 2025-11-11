"""
✅ FINAL VERSION — query_search.py
Compatible with azure-search-documents==11.7.0b1
Uses VectorizedQuery for semantic search with Azure OpenAI + Key Vault.
"""

from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.core.credentials import AzureKeyCredential
from azure.search.documents import SearchClient
from azure.search.documents.models import VectorizedQuery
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
# 🔗 2️⃣ Initialize Clients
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
# 🧠 3️⃣ Create Embedding for Query
# -------------------------------------------------------------------
def get_embedding(query_text: str):
    """Generate embedding vector from the query using Azure OpenAI."""
    response = openai_client.embeddings.create(
        model="text-embedding-3-small",
        input=query_text
    )
    return [float(x) for x in response.data[0].embedding]

# -------------------------------------------------------------------
# 🔍 4️⃣ Semantic Search Function (VectorizedQuery)
# -------------------------------------------------------------------
def search_semantic(query: str, top_k: int = 5):
    """Perform semantic search using vector embeddings."""
    try:
        # Generate query embedding
        vector = get_embedding(query)

        # Wrap vector in a VectorizedQuery (new syntax for 11.7.0b1)
        vector_query = VectorizedQuery(
            vector=vector,
            k_nearest_neighbors=top_k,
            fields="embedding"
        )

        # Perform vector search
        results = search_client.search(
            search_text=None,
            vector_queries=[vector_query]
        )

        output = []
        for result in results:
            output.append({
                "rule_id": result.get("rule_id", ""),
                "title": result.get("title", ""),
                "description": result.get("description", ""),
                "severity": result.get("severity", ""),
                "score": result.get("@search.score", 0)
            })
        return output

    except Exception as e:
        raise RuntimeError(f"❌ Search failed: {e}")

# -------------------------------------------------------------------
# 🧪 5️⃣ Run from Command Line
# -------------------------------------------------------------------
if __name__ == "__main__":
    print("\n🔎 Semantic Search Interface (Cloud Audit)\n")
    query = input("Enter your search query: ").strip()

    if not query:
        print("⚠️ Empty query entered. Exiting.")
    else:
        print(f"\n🔍 Searching for: {query}\n")
        results = search_semantic(query, top_k=5)

        if not results:
            print("❌ No matching rules found.")
        else:
            for i, res in enumerate(results, start=1):
                print(f"{i}. [{res['rule_id']}] {res['title']} (Severity: {res['severity']})")
                print(f"   → {res['description'][:200]}...")
                print(f"   Score: {res['score']:.4f}\n")
