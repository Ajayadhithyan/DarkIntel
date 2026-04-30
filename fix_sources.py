"""Fix: Remove fake .onion sources that cause Tor warnings."""
from pymongo import MongoClient

db = MongoClient("mongodb://localhost:27017/")["darkweb_threat_intel"]

# Show all sources
print("Current sources:")
for s in db.sources.find():
    print(f"  {s['name']:25s} | {s['url']}")

# Remove any .onion sources (they're fake demo URLs)
result = db.sources.delete_many({"url": {"$regex": r"\.onion"}})
print(f"\nRemoved {result.deleted_count} fake .onion sources.")

# Show remaining
print("\nRemaining sources:")
for s in db.sources.find():
    print(f"  {s['name']:25s} | {s['url']}")
