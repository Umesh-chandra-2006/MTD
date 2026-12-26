import os
from aiohttp import web
from app.server import make_app, key_from_env
from src.decoy.decoy import Decoy


def make_decoy(key):
    return make_app(Decoy(), key)


if __name__ == "__main__":
    web.run_app(make_decoy(key_from_env()), port=int(os.environ.get("PORT", 8002)))
