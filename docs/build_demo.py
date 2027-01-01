#!/usr/bin/env python3
"""Builds docs/index.html, a copy of the demo that needs no server.

The findings come from a real scan of the made-up account by guard/, so the rules and wording are the
agent's own. Only the button clicks are handled by the small script below. Run: python3 docs/build_demo.py
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from guard.agent import Guard
from guard.box import FakeBox

ENGINE = r"""
const BASE = __BASE__;
function makeDemo() {
  const closed = new Set(), log = [];
  let findings = [], status = {}, scan = null, fixed = 0;
  const live = f => f.exposures.filter(e => !closed.has(e.kind + e.id));
  const note = (action, more) => log.unshift({time: new Date().toISOString(), action, ...more});
  const view = () => ({demo: true, scan, log: log.slice(0, 50),
    findings: findings.map(f => ({...f, status: status[f.key] || {state: 'open'}})),
    numbers: {fixed, false_alarms: findings.filter(f => (status[f.key] || {}).state === 'false_alarm').length}});
  return (action, key) => {
    if (action === 'state' || action === 'explain') return view();
    if (action === 'scan') {
      findings = BASE.findings.map(f => ({...f, exposures: live(f)})).filter(f => f.exposures.length);
      const kept = {};
      for (const f of findings) if (['confirmed', 'false_alarm'].includes((status[f.key] || {}).state)) kept[f.key] = status[f.key];
      status = kept;
      scan = {...BASE.scan, flagged: findings.length, seconds: 0};
      note('scan', {files: scan.files, flagged: scan.flagged});
      return view();
    }
    const f = findings.find(x => x.key === key);
    if (!f) throw Error('No such finding. Run a scan first.');
    const state = (status[key] || {}).state;
    if (action === 'simulate') f.exposures.forEach(e => closed.add(e.kind + e.id));
    if (action === 'confirm' && state !== 'fixed') { status[key] = {state: 'confirmed'}; note('person_confirmed', {name: f.name}); }
    if (action === 'false_alarm') { status[key] = {state: 'false_alarm'}; note('person_marked_false_alarm', {name: f.name}); }
    if (action === 'verify') {
      if (state !== 'confirmed') throw Error('Confirm this finding first.');
      const open = live(f);
      if (open.length) {
        f.exposures = open;
        status[key] = {state: 'confirmed', message: 'Still shared by link on ' + open.map(e => '"' + e.name + '"').join(', ') + '.'};
        note('verify_still_shared', {name: f.name});
      } else {
        status[key] = {state: 'fixed', message: 'Box confirms the link is closed.'};
        fixed++;
        note('verified_fixed', {name: f.name});
      }
    }
    return view();
  };
}
if (typeof window !== 'undefined') {
  const demo = makeDemo();
  window.fetch = async (url, o) => {
    try { const v = demo(url.replace('/api/', ''), o && JSON.parse(o.body).key); return {ok: true, json: async () => v}; }
    catch (e) { return {ok: false, json: async () => ({error: e.message})}; }
  };
}
"""


def main():
    v = Guard(FakeBox(), use_claude=False).scan()
    base = {"scan": v["scan"], "findings": [{k: x for k, x in f.items() if k != "status"} for f in v["findings"]]}
    engine = ENGINE.replace("__BASE__", json.dumps(base).replace("<", "\\u003c"))
    with open(os.path.join(HERE, "..", "web", "index.html"), encoding="utf-8") as f:
        page = f.read()
    for old, new in (
        ("Demo with made-up files. It is not connected to any real Box account.",
         "Demo with made-up files, running in your browser. The real agent was built on a Fly.io Sprite with the Box "
         "connector: <a href=\"https://x.com/theguynextd0r/status/2137136973215072541\">watch it work on a real Box account</a>."),
        ("#demo{", "#demo a{color:inherit}\n#demo{"),
        ("<script>", "<script>" + engine + "</script>\n<script>"),
    ):
        assert page.count(old) == 1, old
        page = page.replace(old, new)
    with open(os.path.join(HERE, "index.html"), "w", encoding="utf-8") as f:
        f.write(page)


if __name__ == "__main__":
    main()
