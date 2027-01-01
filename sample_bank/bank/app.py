"""The bank's HTTP API. Run it with: flask --app bank.app run"""

from flask import Flask, abort, jsonify, request

from bank.audit import AuditTrail
from bank.card_vault import CardVault
from bank.keyring import Keyring
from bank.kyc import KycStore
from bank.payments import PaymentSigner
from bank.sessions import SessionTokens
from bank.statements import StatementArchive

# Demo customers. A real bank would never keep PINs like this.
CUSTOMERS = {
    "amara": {"pin": "4821", "account": "NG-1001", "balance": 250_000},
    "tomas": {"pin": "7730", "account": "NG-1002", "balance": 90_000},
}


def create_app() -> Flask:
    app = Flask(__name__)
    keyring = Keyring()
    audit, cards, kyc = AuditTrail(keyring), CardVault(keyring), KycStore(keyring)
    payments, sessions, statements = (
        PaymentSigner(keyring), SessionTokens(keyring), StatementArchive(keyring),
    )
    accounts = {c["account"]: c["balance"] for c in CUSTOMERS.values()}
    saved_cards: dict[str, list[dict]] = {}
    documents: dict[str, list[dict]] = {}
    ledger: list[dict] = []

    def current_customer() -> str:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            abort(401)
        customer = sessions.customer(auth.removeprefix("Bearer "))
        return customer or abort(401)

    def _json_object() -> dict:
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            abort(400)
        return body

    @app.post("/login")
    def login():
        body = _json_object()
        cid, pin = body.get("customer"), body.get("pin")
        if not isinstance(cid, str) or not isinstance(pin, str):
            abort(400)
        customer = CUSTOMERS.get(cid)
        if not customer or customer["pin"] != pin:
            abort(401)
        audit.append("login", {"customer": cid})
        return jsonify(token=sessions.issue(cid))

    @app.get("/balance")
    def balance():
        return jsonify(balance=accounts[CUSTOMERS[current_customer()]["account"]])

    @app.post("/cards")
    def add_card():
        customer = current_customer()
        number = _json_object().get("number")
        if not isinstance(number, str):
            abort(400)
        number = number.strip()
        if len(number) < 4:
            abort(400)
        record = cards.store(number)
        saved_cards.setdefault(customer, []).append(record)
        audit.append("card added", {"customer": customer, "last4": record["last4"]})
        return jsonify(last4=record["last4"]), 201

    @app.post("/documents")
    def add_document():
        customer = current_customer()
        documents.setdefault(customer, []).append(kyc.seal(customer, request.get_data()))
        audit.append("document added", {"customer": customer})
        return jsonify(count=len(documents[customer])), 201

    @app.post("/transfers")
    def transfer():
        source = CUSTOMERS[current_customer()]["account"]
        body = _json_object()
        amount, target = body.get("amount"), body.get("to")
        if type(amount) is not int or amount <= 0 or not isinstance(target, str) or target not in accounts or target == source:
            abort(400)
        if accounts[source] < amount:
            abort(409)
        signed = payments.sign({"id": len(ledger) + 1, "from": source, "to": target, "amount": amount})
        if not payments.verify(signed):
            abort(500)
        accounts[source] -= amount
        accounts[target] += amount
        ledger.append(signed)
        audit.append("transfer", signed["instruction"])
        return jsonify(signed["instruction"]), 201

    @app.get("/statement")
    def statement():
        account = CUSTOMERS[current_customer()]["account"]
        rows = [s["instruction"] for s in ledger if account in (s["instruction"]["from"], s["instruction"]["to"])]
        text = "\n".join(f"#{r['id']} {r['from']} -> {r['to']} {r['amount']}" for r in rows)
        sealed = statements.seal(account, text)
        return jsonify(statement=statements.open(sealed), audit_ok=audit.verify())

    return app
