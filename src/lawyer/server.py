import os
from aiohttp import web
from app.server import make_app, key_from_env
from src.common.config import Params
from src.lawyer.lawyer import Lawyer

if __name__ == "__main__":
    p = os.environ.get("MTD_PARAMS")
    web.run_app(make_app(Lawyer(Params.load(p) if p else Params()), key_from_env()), port=int(os.environ.get("PORT", 8003)))
