"""Loads the frozen settings for one arm. The funnel and the lawyer both use this, so they cannot disagree."""
import json, os
from src.common.config import Params


def from_env(env=os.environ):
    path, arm = env.get("MTD_PARAMS"), env.get("MTD_ARM", "E6")
    if not path:
        return Params()
    d = json.load(open(path))
    own = {"divert_threshold": 99.0} if arm == "E0" else d["arms"][arm]["settings"]
    return Params(**{**d["params"], "arm": arm.split("-")[0], **own})
