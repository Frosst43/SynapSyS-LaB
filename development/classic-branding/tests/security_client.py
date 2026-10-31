"""Authentication fixtures for retained Foundation HTTP assertions only.

The product has no testing bypass. These clients perform the real access
challenge and login exchange using the temporary installation's local code.
Security rejection tests use http.client directly, never this convenience client.
"""

from http.client import HTTPConnection as RawHTTPConnection
import json
import re
from weakref import WeakValueDictionary

from synapsys_lab.host import make_server as product_make_server
from synapsys_lab.local_auth import COOKIE_NAME, read_access_code


_SERVERS = WeakValueDictionary()


def make_server(*args, **kwargs):
    server = product_make_server(*args, **kwargs)
    server._foundation_test_session = None
    _SERVERS[server.server_address[1]] = server
    return server


def authenticated_headers(port):
    server = _SERVERS[port]
    if server._foundation_test_session is None:
        connection = RawHTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request("GET", "/access")
            response = connection.getresponse()
            raw = response.read().decode("utf-8")
            if response.status != 200:
                raise AssertionError("access fixture failed")
            challenge_cookie = response.getheader("Set-Cookie").split(";", 1)[0]
            csrf = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', raw).group(1)
            body = json.dumps({"access_code": read_access_code(server.security.private_root)})
            connection.request("POST", "/api/v1/session/login", body=body, headers={
                "Origin": f"http://127.0.0.1:{port}", "Cookie": challenge_cookie,
                "X-CSRF-Token": csrf, "Content-Type": "application/json"})
            response = connection.getresponse()
            payload = json.loads(response.read())
            if response.status != 200:
                raise AssertionError("login fixture failed")
            cookie = next(value.split(";", 1)[0] for key, value in response.getheaders()
                          if key.lower() == "set-cookie" and value.startswith(COOKIE_NAME + "="))
            server._foundation_test_session = {
                "Cookie": cookie, "X-CSRF-Token": payload["csrf_token"],
                "Origin": f"http://127.0.0.1:{port}"}
        finally:
            connection.close()
    return dict(server._foundation_test_session)


class HTTPConnection(RawHTTPConnection):
    def request(self, method, url, body=None, headers=None, *, encode_chunked=False):
        merged = authenticated_headers(self.port)
        merged.update(headers or {})
        return super().request(method, url, body=body, headers=merged,
                               encode_chunked=encode_chunked)
