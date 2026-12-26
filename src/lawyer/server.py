import os
from aiohttp import web
from app.server import make_app, key_from_env
from src.funnel.settings import from_env
from src.lawyer.lawyer import Lawyer

if __name__ == "__main__":
    web.run_app(make_app(Lawyer(from_env()), key_from_env()), port=int(os.environ.get("PORT", 8003)))
