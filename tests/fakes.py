"""Fake ``nmap`` and ``msfrpc`` modules.

The framework imports both libraries lazily, so tests inject these fakes via
``unittest.mock.patch.dict(sys.modules, ...)`` to exercise the real parsing and
RPC logic without the actual tools installed.
"""


def fake_nmap_module(hosts: dict):
    """Return a fake ``nmap`` module whose PortScanner serves ``hosts``.

    ``hosts`` maps IP -> dict with optional keys: state, hostnames, osmatch,
    protocols (proto -> port -> port-info-dict).
    """

    class FakeHost:
        def __init__(self, data: dict):
            self._data = data

        def state(self):
            return self._data.get("state", "up")

        def hostnames(self):
            # Mirror python-nmap: entries are dicts like {"name": ..., "type": ...}.
            # Accept plain strings in test data for readability.
            out = []
            for entry in self._data.get("hostnames", []):
                if isinstance(entry, dict):
                    out.append(entry)
                else:
                    out.append({"name": str(entry), "type": ""})
            return out

        def all_protocols(self):
            return list(self._data.get("protocols", {}).keys())

        def get(self, key, default=None):
            return self._data.get(key, default)

        def __getitem__(self, proto):
            return self._data["protocols"][proto]

    class PortScanner:
        def __init__(self):
            self._hosts = {ip: FakeHost(data) for ip, data in hosts.items()}

        def scan(self, hosts, arguments, timeout=None):
            # Data is pre-supplied; nothing to do.
            self.arguments = arguments

        def all_hosts(self):
            return list(self._hosts.keys())

        def __getitem__(self, ip):
            return self._hosts[ip]

    class FakeNmap:
        pass

    # Assignment happens in function scope (class bodies can't see it).
    FakeNmap.PortScanner = PortScanner
    return FakeNmap


def open_port(name="", product="", version="", extra="", cpe="", scripts=None):
    """Build a port-info dict in python-nmap's shape."""
    return {
        "state": "open",
        "name": name,
        "product": product,
        "version": version,
        "extrainfo": extra,
        "cpe": cpe,
        "script": scripts or {},
    }


def fake_msfrpc_module(login_ok=True, version="6.4.0", module_present=True,
                       sessions_after=None, fail_execute=False):
    """Return ``(fake_module, state)``.

    ``sessions_after`` — the Nth call to ``session.list`` returns a session.
    If None, sessions never appear (good for timeout tests).
    """
    state = {
        "login_count": 0,
        "calls": [],
        "executes": [],
        "session_list_calls": 0,
        "connect_opts": None,
    }

    class Msfrpc:
        # Each RPC connection polls session.list independently (as in reality),
        # so the session counter is per-instance, not shared across threads.
        _session_calls = 0

        def __init__(self, opts=None):
            self.opts = opts or {}
            self._session_calls = 0
            state["connect_opts"] = self.opts

        def login(self, user, password):
            state["login_count"] += 1
            return login_ok

        def call(self, method, opts=None):
            state["calls"].append((method, opts))
            if method == "core.version":
                return {"version": version}
            if method == "module.exploits":
                # Newer msfrpcd builds use the "modules" key.
                return {"modules": ["exploit/linux/ftp/vsftpd_234_backdoor"] if module_present else []}
            if method == "module.info":
                return {"name": "x", "fullname": "x"} if module_present else {"error": True}
            if method == "module.execute":
                state["executes"].append((method, opts))
                if fail_execute:
                    return {"error": True, "error_message": "boom"}
                return {"job_id": "JOB1"}
            if method == "session.list":
                self._session_calls += 1
                state["session_list_calls"] += 1
                if sessions_after is not None and self._session_calls >= sessions_after:
                    return {"1": {"type": "meterpreter", "info": "fake"}}
                return {}
            if method == "job.stop":
                return {}
            return {}

    class FakeMsfrpc:
        pass

    FakeMsfrpc.Msfrpc = Msfrpc
    return FakeMsfrpc, state
