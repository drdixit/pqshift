"""Card numbers, identity documents and statements must stay private and tamper-evident."""

import json

import pytest
from cryptography.exceptions import InvalidTag

from bank import card_vault, kyc, statements
from bank.keyring import Keyring
from tests.conftest import altered

REJECTED = (InvalidTag, ValueError, KeyError)


def card(keyring):
    vault = card_vault.CardVault(keyring)
    return lambda: vault.store("4000001234567899"), vault.reveal, "4000001234567899"


def document(keyring):
    store = kyc.KycStore(keyring)
    return lambda: store.seal("amara", b"passport scan"), store.open, b"passport scan"


def statement(keyring):
    archive = statements.StatementArchive(keyring)
    return lambda: archive.seal("NG-1001", "opening balance"), archive.open, "opening balance"


KINDS = pytest.mark.parametrize("kind", [card, document, statement])


@KINDS
def test_round_trip_survives_json(kind, keyring):
    seal, open_, plain = kind(keyring)
    assert open_(json.loads(json.dumps(seal()))) == plain


@KINDS
def test_same_input_never_gives_the_same_record(kind, keyring):
    seal, _, _ = kind(keyring)
    assert seal() != seal()


@KINDS
def test_plaintext_is_not_in_the_record(kind, keyring):
    seal, _, plain = kind(keyring)
    text = plain if isinstance(plain, str) else plain.decode()
    assert text not in json.dumps(seal())


@KINDS
def test_changing_any_field_is_rejected(kind, keyring):
    seal, open_, _ = kind(keyring)
    for field, record in altered(seal()):
        with pytest.raises(REJECTED):
            open_(record)
            pytest.fail(f"accepted a record with a changed {field}")


@KINDS
def test_another_bank_cannot_open_the_record(kind, keyring):
    seal, _, _ = kind(keyring)
    other_seal, other_open, _ = kind(Keyring())
    other_kid = other_seal()["kid"]
    with pytest.raises(REJECTED):
        other_open({**seal(), "kid": other_kid})


@pytest.mark.parametrize(
    "name, opener, plain",
    [
        ("card", lambda k: card_vault.CardVault(k).reveal, "4000001234567899"),
        ("kyc", lambda k: kyc.KycStore(k).open, b"passport scan"),
        ("statement", lambda k: statements.StatementArchive(k).open, "opening balance 250000"),
    ],
)
def test_records_from_before_the_upgrade_still_open(legacy, name, opener, plain):
    keyring, records = legacy
    assert opener(keyring)(records[name]) == plain
    for field, record in altered(records[name]):
        with pytest.raises(REJECTED):
            opener(keyring)(record)
            pytest.fail(f"accepted an old record with a changed {field}")


@pytest.mark.parametrize("module, kind", [(card_vault, card), (kyc, document), (statements, statement)])
def test_new_records_use_the_current_algorithm_even_with_old_keys_around(legacy, module, kind):
    seal, open_, plain = kind(legacy[0])
    record = seal()
    assert record["alg"] == module.ALG
    assert open_(record) == plain


def test_encoding_unb64_rejects_non_base64_characters():
    from bank.encoding import b64, unb64

    valid = b64(b"hello")
    assert unb64(valid) == b"hello"
    with pytest.raises(ValueError):
        unb64(valid + "!")
