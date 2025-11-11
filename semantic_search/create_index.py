from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.core.credentials import AzureKeyCredential
from azure.search.documents.indexes import SearchIndexClient
from azure.search.documents.indexes.models import (
    SearchIndex,
    SimpleField,
    SearchFieldDataType,
    SearchableField,
    VectorSearch,
    HnswAlgorithmConfiguration,
    VectorSearchProfile,
    SearchField
)

KEY_VAULT_URL = "https://kv-cloud-audit.vault.azure.net/"
credential = DefaultAzureCredential()
kv_client = SecretClient(vault_url=KEY_VAULT_URL, credential=credential)

search_endpoint = kv_client.get_secret("search-endpoint").value
search_key = kv_client.get_secret("search-key").value
index_name = "cloud-audit-rules"

VECTOR_DIMENSIONS = 1536

fields = [
    SimpleField(name="id", type=SearchFieldDataType.String, key=True),
    SearchableField(name="rule_id", type=SearchFieldDataType.String, filterable=True, sortable=True),
    SearchableField(name="title", type=SearchFieldDataType.String),
    SearchableField(name="description", type=SearchFieldDataType.String),
    SearchableField(name="severity", type=SearchFieldDataType.String, filterable=True, sortable=True),

    # ✅ Force resource_types as a string array
    SearchField(
        name="resource_types",
        type=SearchFieldDataType.Collection(SearchFieldDataType.String),
        searchable=True
    ),

    # ✅ Proper vector field definition
    SearchField(
        name="embedding",
        type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
        searchable=True,
        vector_search_dimensions=VECTOR_DIMENSIONS,
        vector_search_profile_name="vector-profile"
    )
]

vector_search = VectorSearch(
    algorithms=[HnswAlgorithmConfiguration(name="vector-algo-config")],
    profiles=[VectorSearchProfile(name="vector-profile", algorithm_configuration_name="vector-algo-config")]
)

index = SearchIndex(name=index_name, fields=fields, vector_search=vector_search)

client = SearchIndexClient(endpoint=search_endpoint, credential=AzureKeyCredential(search_key))

try:
    # Delete old index first to clean up schema mismatches
    client.delete_index(index_name)
    print(f"🗑️ Deleted old index '{index_name}'")
except Exception:
    pass

client.create_index(index)
print(f"✅ Recreated index '{index_name}' successfully.")
