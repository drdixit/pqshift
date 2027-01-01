import pytest

from bank.app import create_app


@pytest.fixture
def client():
    return create_app().test_client()


def login(client, customer="amara", pin="4821"):
    response = client.post("/login", json={"customer": customer, "pin": pin})
    return {"Authorization": f"Bearer {response.get_json()['token']}"}


def test_customer_can_bank(client):
    auth = login(client)
    assert client.post("/cards", json={"number": "4000001234567899"}, headers=auth).get_json() == {"last4": "7899"}
    assert client.post("/documents", data=b"passport scan", headers=auth).status_code == 201
    paid = client.post("/transfers", json={"to": "NG-1002", "amount": 500}, headers=auth)
    assert paid.status_code == 201
    assert client.get("/balance", headers=auth).get_json() == {"balance": 249_500}
    result = client.get("/statement", headers=auth).get_json()
    assert result == {"statement": "#1 NG-1001 -> NG-1002 500", "audit_ok": True}
    assert client.get("/balance", headers=login(client, "tomas", "7730")).get_json() == {"balance": 90_500}


def test_bad_requests_are_refused(client):
    assert client.post("/login", json={"customer": "amara", "pin": "0000"}).status_code == 401
    assert client.get("/balance").status_code == 401
    auth = login(client)
    for amount, status in ((0, 400), (-5, 400), ("5", 400), (True, 400), (10**9, 409)):
        response = client.post("/transfers", json={"to": "NG-1002", "amount": amount}, headers=auth)
        assert response.status_code == status, amount
    assert client.get("/balance", headers=auth).get_json() == {"balance": 250_000}
    padded = client.post("/cards", json={"number": " 12345678   "}, headers=auth)
    assert padded.status_code == 201 and padded.get_json() == {"last4": "5678"}
