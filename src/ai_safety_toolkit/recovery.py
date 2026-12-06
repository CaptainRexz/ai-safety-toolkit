"""Small in-memory recovery copies; never overwrites the source or destination."""
from dataclasses import dataclass
import hashlib
from pathlib import Path

from .core import Policy


@dataclass(frozen=True)
class Snapshot:
    data: bytes
    sha256: str

    @classmethod
    def capture(cls, policy: Policy, relative_path: str) -> "Snapshot":
        p = policy.path(relative_path)
        with p.open("rb") as source:
            data = source.read(policy.max_bytes + 1)
        if len(data) > policy.max_bytes:
            raise ValueError("snapshot too large")
        # Text only; refuse known credentials instead of persisting them.
        text = data.decode("utf-8")
        if policy.secrets.contains(text):
            raise ValueError("possible secret")
        return cls(data, hashlib.sha256(data).hexdigest())

    def restore_new(self, recovery_root: str | Path, name: str) -> Path:
        if hashlib.sha256(self.data).hexdigest() != self.sha256:
            raise ValueError("snapshot integrity mismatch")
        policy = Policy(recovery_root, max_bytes=1048576)
        if len(self.data) > policy.max_bytes or policy.secrets.contains(self.data.decode("utf-8")):
            raise ValueError("unsafe snapshot")
        target = policy.path(name, write=True)
        # Exclusive create refuses existing files, including dangling symlinks.
        with target.open("xb") as output:
            output.write(self.data)
        return target
