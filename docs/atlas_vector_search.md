# MongoDB Atlas Vector Search Index Setup

The RAG Knowledge Base (`backend/app/rag/vector_store.py`) stores embedded document chunks in the `knowledge_chunks` collection and queries them using MongoDB Atlas `$vectorSearch`.

> **Important:** Atlas Vector Search indexes are managed in MongoDB Atlas (or Atlas CLI/API) and are **not** created automatically by `ensure_platform_indexes()`.

## Required Index Configuration

Create an Atlas Search **Vector Search** index on:
- **Database:** Your configured `MONGODB_DB_NAME` (e.g., `cyber_threat_intelligence`)
- **Collection:** `knowledge_chunks`
- **Index Name:** `knowledge_vector_index` (must match `RAG_VECTOR_INDEX_NAME` in `.env`)

### JSON Definition (Voyage AI `voyage-3.5` = 1024 dimensions)

```json
{
  "fields": [
    {
      "type": "vector",
      "path": "embedding",
      "numDimensions": 1024,
      "similarity": "cosine"
    },
    {
      "type": "filter",
      "path": "category"
    }
  ]
}
```

## Setup Steps in MongoDB Atlas UI

1. Open your Atlas cluster (`Cluster0`) and go to **Atlas Search** -> **Create Search Index**.
2. Choose **Atlas Vector Search** (JSON Editor).
3. Select database `cyber_threat_intelligence` and collection `knowledge_chunks`.
4. Set the index name to `knowledge_vector_index`.
5. Paste the JSON definition above and click **Create Search Index**.
6. Wait until the index status transitions to **Active** before running `POST /api/v1/rag/query`.

If the index is missing or inactive, `POST /api/v1/rag/query` safely returns HTTP `503` with a clear configuration message rather than fabricating results.
