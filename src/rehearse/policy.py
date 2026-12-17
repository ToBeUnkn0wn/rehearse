"""Which MCP tools are reads (passed through) and which are writes (gated)."""

import fnmatch


class PolicyError(ValueError):
    pass


class Policy:
    def __init__(self, data=None):
        data = data or {}
        self.read = [str(p) for p in data.get("read", [])]
        self.write = [str(p) for p in data.get("write", [])]
        self.approval = data.get("approval", "human")
        if self.approval not in ("human", "agent"):
            raise PolicyError('policy.approval must be "human" or "agent", not %r' % self.approval)

    def classify(self, exposed_name, tool_def=None):
        """Return ("read" | "write", reason).

        Order: policy write globs, policy read globs, the downstream's
        annotations.readOnlyHint == true, otherwise write. Globs match the exposed
        name "<server>__<tool>" (case-sensitive).
        """
        for pattern in self.write:
            if fnmatch.fnmatchcase(exposed_name, pattern):
                return "write", "policy write glob %r" % pattern
        for pattern in self.read:
            if fnmatch.fnmatchcase(exposed_name, pattern):
                return "read", "policy read glob %r" % pattern
        annotations = (tool_def or {}).get("annotations") or {}
        if isinstance(annotations, dict) and annotations.get("readOnlyHint") is True:
            return "read", "downstream says readOnlyHint=true"
        return "write", "unknown, so treated as a write"
