"""Zweiter Faktor (TOTP) in der Core4-Anmeldung.

Der Ablauf: Passwort stimmt -> KEIN volles Token, sondern ein kurzlebiges
Zwischen-Token (Zweck "mfa"). Erst ein gueltiger TOTP- oder Notfall-Code an
/mfa/verify tauscht es gegen ein volles Zugangs-Token (mit amr-Nachweis).

Belegt wird:
* Einrichtung (enroll) und voller zweistufiger Login,
* Passwort allein oeffnet KEINEN geschuetzten Endpunkt,
* ein altes Passwort-Token (amr nur "pwd") wird nach Einschalten von
  mfa_required abgelehnt,
* falscher Code -> 401, derselbe Code nicht zweimal (Replay),
* Notfall-Code genau einmal,
* Sperre nach zu vielen Fehlversuchen,
* Maschinenkonto (service) ohne zweiten Faktor,
* normaler Login ohne MFA bleibt unveraendert.
"""
import datetime
import os

import jwt
import pyotp
import pytest

import core4.base.main
from tests.api.test_test import setup, core4api, mongodb

_ = setup
_ = core4api
_ = mongodb


@pytest.fixture(autouse=True)
def mfa_key():
    # Ohne Schluessel ist die Einrichtung gesperrt (gewollt, Repo ist public).
    os.environ["CORE4_OPTION_api__mfa__secret_key"] = "test-mfa-key-0123456789"
    yield
    os.environ.pop("CORE4_OPTION_api__mfa__secret_key", None)


def _secret_alg():
    c = core4.base.main.CoreBase().config
    return c.api.token.secret, c.api.token.algorithm


def _mint(name, purpose="access", amr=None, secs=60):
    """Baut ein Token wie der Server, fuer die Negativ-Tests."""
    secret, alg = _secret_alg()
    payload = {
        "name": name,
        "purpose": purpose,
        "timestamp": datetime.datetime.utcnow().timestamp(),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(seconds=secs),
    }
    if amr is not None:
        payload["amr"] = amr
    t = jwt.encode(payload, secret, alg)
    return t.decode() if isinstance(t, bytes) else t


async def _make_user(core4api, name="mfauser", pw="password"):
    await core4api.login()
    rv = await core4api.post("/core4/api/v1/roles", json=dict(
        name=name, realname="mfa test", passwd=pw,
        email="%s@user.com" % name, perm=["api://core4.api.v1"]))
    assert rv.code == 200
    return rv.json()["data"]["_id"]


async def _enroll(core4api, name, pw):
    """Legt den Nutzer an, richtet TOTP ein und schaltet mfa_required an.
    Gibt das TOTP-Geheimnis und die Notfall-Codes zurueck."""
    user_id = await _make_user(core4api, name, pw)
    await core4api.login(name, pw)                 # volles Token, amr ["pwd"]
    rv = await core4api.get("/core4/api/v1/mfa/enroll")
    assert rv.code == 200, "enroll start fehlgeschlagen (%s)" % rv.code
    secret = rv.json()["data"]["secret"]
    recovery = rv.json()["data"]["recovery_codes"]
    assert len(recovery) == 10
    code = pyotp.TOTP(secret).now()
    rv = await core4api.post("/core4/api/v1/mfa/enroll", json={"code": code})
    assert rv.code == 200, "enroll confirm fehlgeschlagen (%s)" % rv.code
    core4api.token = None
    return user_id, secret, recovery


async def test_voller_zweistufiger_login(core4api):
    _, secret, _ = await _enroll(core4api, "mfauser", "password")
    # Passwort allein -> Zwischen-Token, KEIN volles Token
    rv = await core4api.get(
        "/core4/api/v1/login?username=mfauser&password=password")
    assert rv.code == 200
    data = rv.json()["data"]
    assert data.get("mfa_required") is True
    assert data.get("token") is None, "Passwort allein gab ein volles Token"
    mfa_token = data["mfa_token"]
    # Zweiter Faktor -> volles Token
    code = pyotp.TOTP(secret).now()
    rv = await core4api.post("/core4/api/v1/mfa/verify",
                             json={"mfa_token": mfa_token, "code": code})
    assert rv.code == 200, "mfa verify schlug fehl (%s)" % rv.code
    token = rv.json()["data"]["token"]
    assert token
    # volles Token oeffnet einen geschuetzten Endpunkt
    core4api.token = token
    rv = await core4api.get("/core4/api/v1/profile")
    assert rv.code == 200
    assert rv.json()["data"]["name"] == "mfauser"


async def test_passwort_allein_kein_zugriff(core4api):
    """Ein reines Passwort (Basic/Parameter) darf an einem geschuetzten
    Endpunkt keinen Zugriff geben, sobald MFA an ist."""
    await _enroll(core4api, "mfauser", "password")
    core4api.token = None
    rv = await core4api.get(
        "/core4/api/v1/profile?username=mfauser&password=password")
    assert rv.code == 401


async def test_altes_passwort_token_abgelehnt(core4api):
    """Ein Zugangs-Token ohne zweiten Faktor (amr nur 'pwd') wird nach dem
    Einschalten von mfa_required abgelehnt."""
    await _enroll(core4api, "mfauser", "password")
    core4api.token = _mint("mfauser", purpose="access", amr=["pwd"])
    rv = await core4api.get("/core4/api/v1/profile")
    assert rv.code == 401


async def test_falscher_code_und_replay(core4api):
    _, secret, _ = await _enroll(core4api, "mfauser", "password")

    async def _mfa_token():
        rv = await core4api.get(
            "/core4/api/v1/login?username=mfauser&password=password")
        return rv.json()["data"]["mfa_token"]

    # falscher Code -> 401
    rv = await core4api.post("/core4/api/v1/mfa/verify",
                             json={"mfa_token": await _mfa_token(),
                                   "code": "000000"})
    assert rv.code == 401
    # richtiger Code -> 200
    code = pyotp.TOTP(secret).now()
    rv = await core4api.post("/core4/api/v1/mfa/verify",
                             json={"mfa_token": await _mfa_token(),
                                   "code": code})
    assert rv.code == 200
    # derselbe Code noch einmal -> 401 (Replay-Schutz)
    rv = await core4api.post("/core4/api/v1/mfa/verify",
                             json={"mfa_token": await _mfa_token(),
                                   "code": code})
    assert rv.code == 401, "derselbe Code wurde zweimal akzeptiert"


async def test_notfall_code_genau_einmal(core4api):
    _, _, recovery = await _enroll(core4api, "mfauser", "password")
    one = recovery[0]

    async def _mfa_token():
        rv = await core4api.get(
            "/core4/api/v1/login?username=mfauser&password=password")
        return rv.json()["data"]["mfa_token"]

    rv = await core4api.post("/core4/api/v1/mfa/verify",
                             json={"mfa_token": await _mfa_token(),
                                   "recovery": one})
    assert rv.code == 200
    # derselbe Notfall-Code ein zweites Mal -> 401
    rv = await core4api.post("/core4/api/v1/mfa/verify",
                             json={"mfa_token": await _mfa_token(),
                                   "recovery": one})
    assert rv.code == 401


async def test_sperre_nach_fehlversuchen(core4api):
    _, secret, _ = await _enroll(core4api, "mfauser", "password")

    async def _mfa_token():
        rv = await core4api.get(
            "/core4/api/v1/login?username=mfauser&password=password")
        return rv.json()["data"]["mfa_token"]

    for _ in range(5):
        rv = await core4api.post("/core4/api/v1/mfa/verify",
                                 json={"mfa_token": await _mfa_token(),
                                       "code": "000000"})
        assert rv.code == 401
    # jetzt gesperrt: auch ein richtiger Code wird abgelehnt
    code = pyotp.TOTP(secret).now()
    rv = await core4api.post("/core4/api/v1/mfa/verify",
                             json={"mfa_token": await _mfa_token(),
                                   "code": code})
    assert rv.code == 401, "Konto war trotz Fehlversuchen nicht gesperrt"


async def test_service_konto_ohne_zweiten_faktor(core4api, mongodb):
    """Ein Maschinenkonto (service) meldet sich mit Passwort/Token ohne
    zweiten Faktor an, auch wenn mfa_required gesetzt ist."""
    user_id = await _make_user(core4api, "svc", "password")
    from bson.objectid import ObjectId
    mongodb["sys.mfa"].insert_one({
        "_id": ObjectId(user_id),
        "mfa_required": True,
        "enrolled": True,
        "service": True,
        "last_step": 0,
        "attempts": 0,
        "locked_until": None,
    })
    core4api.token = None
    rv = await core4api.get(
        "/core4/api/v1/login?username=svc&password=password")
    assert rv.code == 200
    assert rv.json()["data"]["token"], "service-Konto bekam kein volles Token"


async def test_normaler_login_unveraendert(core4api):
    """Regression: ein Konto ohne MFA meldet sich wie bisher an und bekommt
    sofort ein volles Token."""
    await core4api.login()
    rv = await core4api.get("/core4/api/v1/profile")
    assert rv.code == 200
    rv = await core4api.get("/core4/api/v1/login?username=admin&password=hans")
    assert rv.code == 200
    assert rv.json()["data"]["token"]
