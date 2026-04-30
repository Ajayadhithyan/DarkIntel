"""
Telegram Fix - Try multiple methods to find working chat ID.
"""
import requests

BOT_TOKEN = "8625687642:AAER00G51GW3CUelc5b66ol7mn0xv0Fd0J4"
CHAT_ID = "6559011350"
API = f"https://api.telegram.org/bot{BOT_TOKEN}"

print("=" * 50)
print("  Telegram Diagnostic")
print("=" * 50)

# 1. Verify bot
print("\n[1] Bot check...")
r = requests.get(f"{API}/getMe", timeout=10).json()
print(f"    Bot: @{r['result']['username']} ({r['result']['first_name']})")

# 2. Try sending to the given chat_id
print(f"\n[2] Trying chat_id: {CHAT_ID}...")
r = requests.post(f"{API}/sendMessage", json={
    "chat_id": CHAT_ID,
    "text": "Test from DarkIntel"
}, timeout=10).json()
if r.get("ok"):
    print("    SUCCESS! Message sent.")
else:
    print(f"    FAILED: {r.get('description', 'Unknown error')}")

# 3. Try as integer
print(f"\n[3] Trying chat_id as int: {int(CHAT_ID)}...")
r = requests.post(f"{API}/sendMessage", json={
    "chat_id": int(CHAT_ID),
    "text": "Test from DarkIntel"
}, timeout=10).json()
if r.get("ok"):
    print("    SUCCESS! Message sent.")
else:
    print(f"    FAILED: {r.get('description', 'Unknown error')}")

# 4. Check for any updates/messages ever received
print(f"\n[4] Checking ALL updates...")
r = requests.get(f"{API}/getUpdates?offset=-100", timeout=10).json()
if r.get("ok"):
    updates = r.get("result", [])
    print(f"    Total updates: {len(updates)}")
    if updates:
        for u in updates:
            msg = u.get("message") or u.get("my_chat_member", {})
            if "chat" in msg:
                c = msg["chat"]
                print(f"    Chat ID: {c.get('id')} | Type: {c.get('type')} | Name: {c.get('first_name', c.get('title', '?'))}")
    else:
        print("    NO updates at all. Nobody has EVER messaged this bot.")
        print()
        print("    ============================================")
        print("    YOU MUST DO THIS ON YOUR PHONE:")
        print("    1. Open Telegram")
        print("    2. Click this link: https://t.me/Darkwebscrap_bot")  
        print("    3. Press START")
        print("    4. Then run this script again")
        print("    ============================================")
else:
    print(f"    Error: {r}")

# 5. Try getChat
print(f"\n[5] Trying getChat for {CHAT_ID}...")
r = requests.get(f"{API}/getChat?chat_id={CHAT_ID}", timeout=10).json()
if r.get("ok"):
    chat = r["result"]
    print(f"    Found: {chat.get('first_name', '?')} ({chat.get('type')})")
else:
    print(f"    FAILED: {r.get('description')}")
    print("    This confirms the bot has never interacted with this user.")
