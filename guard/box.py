"""Read-only Box access through the Sprites gateway.

There is no Box token here, and no method that writes. The gateway adds the
credential after the request has left the Sprite.
"""
import json
import urllib.error
import urllib.parse
import urllib.request

FIELDS = "name,type,size,shared_link,path_collection"
PAGE = 1000


class BoxError(Exception):
    pass


class BoxClient:
    def __init__(self, base_url, timeout=20):
        self.base = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path, limit=None):
        try:
            with urllib.request.urlopen(self.base + path, timeout=self.timeout) as r:
                return r.read(limit) if limit else r.read()
        except urllib.error.HTTPError as e:
            raise BoxError(f"Box gateway answered HTTP {e.code}") from e
        except (OSError, ValueError) as e:
            raise BoxError(f"Could not reach the Box gateway ({type(e).__name__})") from e

    def _json(self, path):
        try:
            return json.loads(self._get(path))
        except ValueError as e:
            raise BoxError("Box gateway sent something that is not JSON") from e

    def children(self, folder_id):
        offset = 0
        while True:
            q = urllib.parse.urlencode({"fields": FIELDS, "limit": PAGE, "offset": offset})
            page = self._json(f"/2.0/folders/{int(folder_id)}/items?{q}")
            entries = page["entries"]
            yield from entries
            offset += len(entries)
            if not entries or offset >= page.get("total_count", 0):
                return

    def item(self, kind, item_id):
        kind = {"file": "files", "folder": "folders"}[kind]
        q = urllib.parse.urlencode({"fields": FIELDS})
        return self._json(f"/2.0/{kind}/{int(item_id)}?{q}")

    def content(self, file_id, limit):
        return self._get(f"/2.0/files/{int(file_id)}/content", limit)


def _link(access):
    return {"access": access, "effective_access": access, "is_password_enabled": False}


class FakeBox:
    """Made-up account for the public demo and the tests. Same methods as BoxClient."""

    def __init__(self):
        f = lambda i, n, parent, link, text: dict(
            type="file", id=i, name=n, parent=parent, shared_link=link, text=text, size=len(text))
        d = lambda i, n, parent, link: dict(type="folder", id=i, name=n, parent=parent, shared_link=link, size=0)
        self.items = {("folder", "0"): d("0", "All Files", None, None)}
        for x in [
            f("101", "passwords.txt", "0", _link("open"), b"FAKE DEMO DATA. email password: demo-1234"),
            f("102", "passport-scan.txt", "0", _link("open"), b"FAKE DEMO DATA. Passport no: X0000000"),
            f("103", "lunch-menu.txt", "0", None, b"Monday: rice. Tuesday: beans."),
            f("104", "holiday-playlist.txt", "0", _link("open"), b"1. Sleigh tune 2. Bell tune"),
            f("105", "IMG_2041.jpg", "0", _link("open"), b"\xff\xd8\xff\x00fake"),
            d("200", "HR", "0", _link("company")),
            f("201", "payslip-december.txt", "200", None, b"FAKE DEMO DATA. Net salary: 0.00"),
            f("202", "team-photo-ideas.txt", "200", None, b"Matching sweaters?"),
        ]:
            self.items[(x["type"], x["id"])] = x

    def _view(self, x):
        path, p = [], x["parent"]
        while p is not None:
            folder = self.items[("folder", p)]
            path.insert(0, {"type": "folder", "id": p, "name": folder["name"]})
            p = folder["parent"]
        out = {k: x[k] for k in ("type", "id", "name", "size", "shared_link")}
        out["path_collection"] = {"entries": path}
        return out

    def children(self, folder_id):
        return [self._view(x) for x in self.items.values() if x["parent"] == str(folder_id)]

    def item(self, kind, item_id):
        try:
            return self._view(self.items[(kind, str(item_id))])
        except KeyError:
            raise BoxError("Box gateway answered HTTP 404") from None

    def content(self, file_id, limit):
        return self.items[("file", str(file_id))]["text"][:limit]

    def simulate_person_removing_link(self, kind, item_id):
        self.items[(kind, str(item_id))]["shared_link"] = None
