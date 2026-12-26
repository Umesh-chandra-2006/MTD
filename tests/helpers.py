"""Shared test client: a small browser that keeps cookies and runs against the in-process stack."""
from src.common.web import Req
from sim.stack import Stack


class Browser:
    def __init__(self, stack, addr="10.0.0.1", ua="Mozilla/5.0 Firefox/140", keep_cookies=True, headers=None):
        self.s, self.addr, self.keep = stack, addr, keep_cookies
        self.headers = {"User-Agent": ua, "Accept-Language": "en", **(headers or {})}
        self.cookies = {}

    def do(self, method, path, body=None, dt=0.0, headers=None, query=None):
        self.s.clock.t += dt
        r = self.s.request(Req(method, path, query or {}, {**self.headers, **(headers or {})}, body or {},
                               dict(self.cookies) if self.keep else {}, self.addr))
        if self.keep:
            self.cookies.update(r.set_cookies)
        return r

    def get(self, path, dt=0.0, **k):
        return self.do("GET", path, dt=dt, **k)

    def login(self, user, dt=1.0, password=None):
        return self.do("POST", "/login", {"user": user, "password": password or self.s.app.users[user].password}, dt=dt)

    def session(self):
        return self.s.gate.session_for_cookie(self.cookies.get("sid"))


def new_stack(**k):
    return Stack(**k)
