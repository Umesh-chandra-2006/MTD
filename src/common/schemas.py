"""Typed events shared by every component. Missing, extra or badly typed fields are errors (finding A3)."""
from dataclasses import dataclass, asdict, fields as dc_fields


class SchemaError(ValueError):
    pass


class Event:
    @classmethod
    def fields(cls):
        return {f.name for f in dc_fields(cls)}

    @classmethod
    def from_dict(cls, d):
        if set(d) != cls.fields():
            raise SchemaError(f"{cls.__name__}: missing {cls.fields() - set(d)}, extra {set(d) - cls.fields()}")
        for f in dc_fields(cls):
            ok = (int, float) if f.type is float else f.type
            if isinstance(ok, (type, tuple)) and (not isinstance(d[f.name], ok) or (isinstance(d[f.name], bool) and ok is not bool)):
                raise SchemaError(f"{cls.__name__}.{f.name}: {type(d[f.name]).__name__}")
        return cls(**d)

    def to_dict(self):
        return asdict(self)


@dataclass
class DivertEvent(Event):
    session: str
    t: float
    score: float
    signals: dict
    prior_sessions: int
    known_device: bool
    logged_in: bool
    group: str


@dataclass
class VerdictEvent(Event):
    session: str
    t: float
    decision: str          # release | deny
    reasons: list
    evidence: list
    llr: dict
    elapsed: float


@dataclass
class ControlEvent(Event):
    kind: str
    t: float
    source: str
    detail: dict
