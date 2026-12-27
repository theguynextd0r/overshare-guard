"""Scan, confirm, verify. This never changes anything in Box."""
import datetime
import json
import os
import threading
import time

from . import rules
from .box import BoxError
from .explain import explain, template

BOX_URL = "https://app.box.com/{kind}/{id}"
ORDER = {"high": 0, "medium": 1, "review": 2}


class Guard:
    def __init__(self, box, data_dir=None, use_claude=True):
        self.box, self.dir, self.use_claude = box, data_dir, use_claude
        self.lock = threading.RLock()
        self.state = {"scan": None, "findings": [], "status": {}, "fixed_total": 0}
        self.actions = []
        if data_dir:
            os.makedirs(data_dir, mode=0o700, exist_ok=True)
            self._state_path = os.path.join(data_dir, "state.json")
            self._log_path = os.path.join(data_dir, "actions.jsonl")
            if os.path.exists(self._state_path):
                with open(self._state_path) as f:
                    self.state = json.load(f)
            if os.path.exists(self._log_path):
                with open(self._log_path) as f:
                    self.actions = [json.loads(x) for x in f if x.strip()]

    # -- storage
    def log(self, action, **details):
        row = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
               "action": action, **details}
        self.actions.append(row)
        if self.dir:
            with open(self._log_path, "a") as f:
                f.write(json.dumps(row) + "\n")

    def _save(self):
        if self.dir:
            tmp = self._state_path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.state, f, indent=1)
            os.replace(tmp, self._state_path)

    # -- scan
    def _inspect(self, item):
        """Returns (hits, inspected). Only called for files that are exposed."""
        if rules.extension(item["name"]) not in rules.TEXT_EXT or (item.get("size") or 0) > rules.MAX_READ:
            return [], False
        try:
            raw = self.box.content(item["id"], rules.MAX_READ + 1)
            if len(raw) > rules.MAX_READ:
                return [], False
            return rules.check_text(raw.decode("utf-8-sig")), True
        except (BoxError, UnicodeDecodeError):
            return [], False

    def scan(self):
        with self.lock:
            t0 = time.monotonic()
            findings, errors, files, folders = [], [], 0, 0
            stack, seen = [("0", "All Files", [])], set()
            while stack:
                fid, fname, inherited = stack.pop()
                if fid in seen:
                    continue
                seen.add(fid)
                try:
                    children = list(self.box.children(fid))
                except (BoxError, KeyError, TypeError) as e:
                    errors.append(f"Could not list folder \"{fname}\": {e}")
                    continue
                for item in children:
                    kind = item["type"]
                    if kind not in ("file", "folder"):
                        errors.append(f"Skipped \"{item.get('name')}\": {kind} items are not supported")
                        continue
                    if "shared_link" not in item:
                        own = {"kind": kind, "id": item["id"], "name": item["name"],
                               "access": "unknown", "password": False}
                    else:
                        own = rules.exposure(kind, item["id"], item["name"], item["shared_link"])
                    exposures = ([own] if own else []) + inherited
                    if kind == "folder":
                        folders += 1
                        stack.append((item["id"], item["name"], exposures))
                        if not own:
                            continue
                        exposures = [own]
                    else:
                        files += 1
                    if not exposures:
                        continue
                    hits, inspected = rules.check_name(item["name"]), False
                    if kind == "file":
                        more, inspected = self._inspect(item)
                        hits += more
                    level = rules.verdict(exposures, hits, inspected, kind)
                    if level != "clear":
                        findings.append({"key": f"{kind}-{item['id']}", "kind": kind, "id": str(item["id"]),
                                         "name": item["name"], "level": level, "exposures": exposures,
                                         "hits": hits, "inspected": inspected})
            findings.sort(key=lambda f: (ORDER[f["level"]], f["name"].lower()))
            old = self.state["status"]
            # A link that was fixed and is open again needs a fresh decision.
            status = {f["key"]: old[f["key"]] for f in findings
                      if old.get(f["key"], {}).get("state") in ("confirmed", "false_alarm")}
            for f in findings:
                f["explanation"], f["explained_by"] = template(f), "fixed wording"
            self.state.update(findings=findings, status=status, scan={
                "files": files, "folders": folders, "flagged": len(findings), "errors": errors,
                "complete": not errors, "seconds": round(time.monotonic() - t0, 2),
                "finished": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")})
            self.log("scan", files=files, folders=folders, flagged=len(findings),
                     seconds=self.state["scan"]["seconds"], errors=len(errors))
            self._save()
            return self.view()

    def explain(self):
        with self.lock:
            copy = json.loads(json.dumps(self.state["findings"]))
        note = explain(copy, self.use_claude)  # slow, so not under the lock
        with self.lock:
            new = {f["key"]: f for f in copy}
            for f in self.state["findings"]:
                if f["key"] in new:
                    f["explanation"] = new[f["key"]]["explanation"]
                    f["explained_by"] = new[f["key"]]["explained_by"]
            self._save()
            return {**self.view(), "note": note}

    # -- decisions made by a person
    def _finding(self, key):
        for f in self.state["findings"]:
            if f["key"] == key:
                return f
        raise KeyError("No such finding. Run a scan first.")

    def confirm(self, key):
        with self.lock:
            f = self._finding(key)
            if self.state["status"].get(key, {}).get("state") != "fixed":
                self.state["status"][key] = {"state": "confirmed"}
                self.log("person_confirmed", item=key, name=f["name"])
                self._save()
            return self.view()

    def false_alarm(self, key):
        with self.lock:
            f = self._finding(key)
            self.state["status"][key] = {"state": "false_alarm"}
            self.log("person_marked_false_alarm", item=key, name=f["name"])
            self._save()
            return self.view()

    def live_exposures(self, kind, item_id):
        """Asks Box again: the item itself plus every folder above it."""
        item = self.box.item(kind, item_id)
        chain = [(kind, item)]
        for p in item["path_collection"]["entries"]:
            if str(p["id"]) != "0":
                chain.append(("folder", self.box.item("folder", p["id"])))
        # KeyError if shared_link is missing: the caller treats that as "not verified".
        found = (rules.exposure(k, i["id"], i["name"], i["shared_link"]) for k, i in chain)
        return [e for e in found if e]

    def verify(self, key):
        with self.lock:
            f = self._finding(key)
            if self.state["status"].get(key, {}).get("state") != "confirmed":
                raise ValueError("Confirm this finding first.")
            try:
                live = self.live_exposures(f["kind"], f["id"])
            except (BoxError, KeyError, TypeError) as e:
                msg = f"Not verified: {e if isinstance(e, BoxError) else 'Box left out the link details'}"
                self.state["status"][key] = {"state": "confirmed", "message": msg}
                self.log("verify_failed", item=key, name=f["name"])
            else:
                if live:
                    where = ", ".join(f"\"{e['name']}\"" + (" (password on)" if e["password"] else "") for e in live)
                    self.state["status"][key] = {"state": "confirmed", "message": f"Still shared by link on {where}."}
                    f["exposures"] = live
                    self.log("verify_still_shared", item=key, name=f["name"])
                else:
                    self.state["status"][key] = {"state": "fixed", "message": "Box confirms the link is closed."}
                    self.state["fixed_total"] += 1
                    self.log("verified_fixed", item=key, name=f["name"])
            self._save()
            return self.view()

    def view(self):
        out = []
        for f in self.state["findings"]:
            links = [{**e, "url": BOX_URL.format(**e)} for e in f["exposures"]]
            out.append({**f, "exposures": links, "status": self.state["status"].get(f["key"], {"state": "open"})})
        states = [f["status"]["state"] for f in out]
        return {"scan": self.state["scan"], "findings": out, "log": self.actions[-50:][::-1],
                "numbers": {"fixed": self.state["fixed_total"], "false_alarms": states.count("false_alarm")}}
