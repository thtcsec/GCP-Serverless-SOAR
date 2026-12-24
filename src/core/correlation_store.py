"""Optional Firestore index. Enable TTL on the dedicated collection group."""

import os
from datetime import UTC, datetime


class FirestoreIndex:
    def __init__(self, db, collection):
        self.db = db
        self.collection = collection

    def record(self, partition, incident, expires_at):
        from google.cloud.firestore_v1.base_query import FieldFilter

        rows = self.db.collection("soar_entities").document(partition).collection(self.collection)
        rows.document(incident["incident_id"]).set(
            {"incident": incident, "expires_at": datetime.fromtimestamp(expires_at, UTC)}
        )
        for doc in rows.where(filter=FieldFilter("expires_at", ">", datetime.now(UTC))).stream():
            entry = doc.to_dict()
            entry["expires_at"] = entry["expires_at"].timestamp()
            yield entry


def correlation_store():
    name = os.getenv("CORRELATION_COLLECTION")
    if not name:
        return None
    from google.cloud import firestore

    return FirestoreIndex(firestore.Client(), name)
