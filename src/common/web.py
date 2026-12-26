"""Plain request and response objects. The simulator and the HTTP servers both use these."""
from dataclasses import dataclass, field, asdict
from html import escape


@dataclass
class Req:
    method: str
    path: str
    query: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    body: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    addr: str = ""
    user: str | None = None       # set by the funnel only, never copied from the client
    tag: str = ""                 # a per-session label for hidden links and honeytokens, also set by the funnel

    def header(self, name, default=""):
        n = name.lower()
        return next((v for k, v in self.headers.items() if k.lower() == n), default)


@dataclass
class Resp:
    status: int = 200
    body: str = ""
    ctype: str = "text/html"
    headers: dict = field(default_factory=dict)
    set_cookies: dict = field(default_factory=dict)


to_dict = asdict


def page(title, lines=(), links=(), hidden=(), status=200):
    """A small HTML page. `hidden` links are invisible to people but present in the source."""
    out = [f"<title>{escape(title)}</title><h1>{escape(title)}</h1>"]
    out += [f"<p>{escape(str(x))}</p>" for x in lines]
    out += [f'<a href="{escape(h)}">{escape(t)}</a>' for h, t in links]
    out += [f'<a style="display:none" rel="nofollow" tabindex="-1" aria-hidden="true" href="{escape(h)}"></a>' for h in hidden]
    return Resp(status, "\n".join(out))
