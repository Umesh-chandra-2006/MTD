"""What the shop's state-changing requests look like. The shop and the gateway share this, so the gateway can check and
hold a write without sending its contents to the decoy."""
import json
from src.common.web import Resp

ITEMS = 40


def js(obj, status=200):
    return Resp(status, json.dumps(obj), "application/json")


PROCESSING = {"status": "processing"}
# Writes that may be replayed after release: they set one named value, so running them twice changes nothing more.
REPLAYABLE = {("PUT", "/api/address"): "address", ("PUT", "/api/nickname"): "nickname"}
SENSITIVE = {("POST", "/api/transfer"), ("PUT", "/api/address")}


def check_write(method, path, body) -> Resp:
    """The answer to a write by a logged-in user. 202 means acceptable. Production and the decoy give the same answer."""
    if (method, path) == ("POST", "/api/orders"):
        try:
            ok = 1 <= int(body.get("item", 0)) <= ITEMS
        except (TypeError, ValueError, OverflowError):
            ok = False
    elif (method, path) in REPLAYABLE:
        ok = isinstance(body.get("value"), str) and 1 <= len(body["value"]) <= 80
    elif (method, path) == ("POST", "/api/transfer"):
        ok = isinstance(body.get("to"), str) and type(body.get("amount")) in (int, float) and 0 < body["amount"] <= 10_000
    else:
        return js({"error": "not found"}, 404)
    return js(PROCESSING, 202) if ok else js({"error": "bad request"}, 400)


LOGIN_FIRST = ({"error": "login required"}, 401)
