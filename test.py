import requests

def test_send_message():
    target = input("Enter target (phone number or group link): ")
    message = input("Enter message to send: ")
    url = "http://160.191.55.62:8080/api/send"
    payload = {
        "sdt": target if target.isdigit() else None,
        "linkgroup": target if target.startswith("https://zalo.me/g/") else None,
        "message": message,
        "auth_key": "ryan9191"
    }
    response = requests.post(url, json=payload)
    if response.status_code == 200:
        print("Message sent successfully!")
        print(f"Response: {response.json()}")
    else:
        print(f"Failed to send message: {response.text}")
        print(f"Response status code: {response.status_code}")

if __name__ == "__main__":
    test_send_message()