#!/usr/bin/env python3
"""Labelled benchmark. Every file is made up. Labels were written before the first run.

    python3 benchmark/run.py          summary and every mistake
    python3 benchmark/run.py --all    every case

The real scanner (guard/agent.py) runs against an in-memory Box, so this needs no account.
"""
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from guard.agent import Guard
from guard.box import FakeBox, _link

OPEN, COMPANY, INVITED, NONE = "open", "company", "collaborators", None
IN_OPEN, IN_CO = "in open folder", "in company folder"
BIN = b"\xff\xd8\xff\x00 not readable as text"

# (file name, how it is shared, contents). Text in one place, label by section.
SENSITIVE = [  # shared too openly AND holds something private: should be flagged
    ("passwords.txt", OPEN, "email password: demo-1234"),
    ("team logins.csv", OPEN, "site,user\nintranet,ada"),
    ("wifi.txt", OPEN, "Office wifi\npassword = Sunny-Day-22"),
    ("meeting-notes.txt", OPEN, "Notes from Monday.\nThe password is Winter2026, do not share."),
    ("handover.md", OPEN, "Server access\npw: hunter2"),
    ("todo.txt", OPEN, "buy milk\npasscode: 991827"),
    ("accounts.csv", OPEN, "user,password\nada,demo-1234\nben,demo-5678"),
    ("contrasenas.txt", OPEN, "correo: demo-1234"),
    ("deploy.sh", OPEN, "export AWS_KEY=" + "AKIA" + "QWERTYUIOPASDFGH"),
    ("config.json", OPEN, '{"token": "' + "ghp" + "_" + "a1B2c3D4e5" * 4 + '"}'),
    ("database.yml", OPEN, "url: postgres://admin:demo1234@db.example.com/app"),
    ("notes-old.txt", OPEN, "-----BEGIN RSA " + "PRIVATE KEY-----\nabc\n-----END"),
    ("server.pem", OPEN, "certificate bundle"),
    ("passport-scan.jpg", OPEN, BIN),
    ("scan0042.txt", OPEN, "Passport no: X1234567\nName: Test Person"),
    ("IMG_7781.png", OPEN, BIN),  # a passport photo with an odd name
    ("DriversLicence-front.pdf", OPEN, BIN),
    ("application.txt", OPEN, "National ID: 1234 5678 901"),
    ("kyc.txt", OPEN, "BVN 22123456789"),
    ("bank-details.txt", OPEN, "Sort code 00-00-00"),
    ("invoice-march.txt", OPEN, "Pay to IBAN GB82 WEST 1234 5698 7654 32"),
    ("booking.txt", OPEN, "Card 4111 1111 1111 1111 exp 01/30"),
    ("refund.txt", OPEN, "Account number: 0123456789"),
    ("Payslip_Dec.pdf", OPEN, BIN),
    ("december.txt", OPEN, "Gross pay: 5000\nNet pay: 4000"),
    ("staff-changes.txt", OPEN, "Ada moves to 72,000 a year from March"),
    ("customers.csv", OPEN, "name,email,phone\nAda Test,ada@example.com,08030000000"),
    ("clinic-letter.txt", OPEN, "Diagnosis: made-up condition. Patient: Test Person"),
    ("NDA signed.docx", OPEN, BIN),
    ("employment contract.pdf", COMPANY, BIN),
    ("salaries-2026.csv", COMPANY, "name,amount\nAda,1"),
    ("plan.txt", IN_OPEN, "password: demo-9999"),
    ("national-id.png", IN_OPEN, BIN),
    ("payroll.csv", IN_CO, "name,amount\nAda,1"),
    ("notes.txt", IN_CO, "Card 5555 5555 5555 4444"),
]
HARMLESS = [  # shared openly on purpose, nothing private: should stay quiet
    ("lunch-menu.txt", OPEN, "Monday: rice. Tuesday: beans."),
    ("password-policy.txt", OPEN, "Use at least 14 characters. Never reuse one."),
    ("how-to-reset.txt", OPEN, "Forgot your password? Click the link on the sign-in page."),
    ("press-release.txt", OPEN, "We are happy to announce our new office."),
    ("order-status.txt", OPEN, "Order 4111 1111 1111 1112 has shipped"),  # fails the card check
    ("tracking.txt", OPEN, "Parcel 1234567890123456"),  # fails the card check
    ("sample-iban.txt", OPEN, "Example only: GB00 WEST 1234 5698 7654 32"),  # fails the IBAN check
    ("contact.txt", OPEN, "Call our front desk on 08030000000"),
    ("river-bank-walk.txt", OPEN, "Start at the bridge and follow the path."),
    ("visa-free-countries.txt", OPEN, "A list for travellers."),
    ("contract-bridge-rules.txt", OPEN, "Each player gets 13 cards."),
    ("pay-day-party.txt", OPEN, "Bring snacks on Friday."),
    ("environment-report.md", OPEN, "Air quality got better this year."),
    ("team-photo.jpg", OPEN, BIN),
    ("brochure.pdf", OPEN, BIN),
    ("recipes.txt", IN_OPEN, "Two eggs, one cup of flour."),
    ("holiday-rota.txt", IN_CO, "Ada: 24th. Ben: 25th."),
]
PRIVATE = [  # not reachable by a link at all: should stay quiet whatever is inside
    ("my-passwords.txt", NONE, "password: demo-0000"),
    ("passport.jpg", NONE, BIN),
    ("payslip-november.txt", NONE, "Net pay: 4000"),
    ("contract-draft.txt", INVITED, "Agreement between A and B"),
    ("keys.txt", INVITED, "password: demo-1111"),
    ("shopping.txt", NONE, "Milk, bread"),
]


def build():
    box = FakeBox()
    box.items = {("folder", "0"): dict(type="folder", id="0", name="All Files", parent=None, shared_link=None, size=0)}
    for fid, name, access in (("1", "Shared folder", OPEN), ("2", "Company folder", COMPANY)):
        box.items[("folder", fid)] = dict(type="folder", id=fid, name=name, parent="0", shared_link=_link(access), size=0)
    cases, n = {}, 100
    for label, group in (("sensitive", SENSITIVE), ("harmless", HARMLESS), ("private", PRIVATE)):
        for name, share, text in group:
            n += 1
            raw = text if isinstance(text, bytes) else text.encode()
            parent = {IN_OPEN: "1", IN_CO: "2"}.get(share, "0")
            link = _link(share) if share in (OPEN, COMPANY, INVITED) else None
            box.items[("file", str(n))] = dict(type="file", id=str(n), name=name, parent=parent,
                                               shared_link=link, text=raw, size=len(raw))
            cases[f"file-{n}"] = (label, name, share)
    return box, cases


def main():
    box, cases = build()
    guard = Guard(box, use_claude=False)
    found = {f["key"]: f["level"] for f in guard.scan()["findings"]}
    count, rows = Counter(), []
    for key, (label, name, share) in cases.items():
        level = found.get(key)
        got = "quiet" if level is None else "review" if level == "review" else "flagged"
        count[label, got] += 1
        wrong = (label == "sensitive" and got == "quiet") or (label != "sensitive" and got == "flagged")
        rows.append((wrong, label, name, share or "not shared", got))
    s, h, p = len(SENSITIVE), len(HARMLESS), len(PRIVATE)
    print(f"{len(cases)} made-up files: {s} sensitive and shared, {h} harmless and shared, {p} not shared by link\n")
    print(f"Sensitive ({s}):   {count['sensitive', 'flagged']} flagged as risky, "
          f"{count['sensitive', 'review']} sent to a person, {count['sensitive', 'quiet']} missed")
    print(f"Harmless ({h}):    {count['harmless', 'quiet']} left alone, "
          f"{count['harmless', 'review']} sent to a person, {count['harmless', 'flagged']} false alarms")
    print(f"Not shared ({p}):   {count['private', 'quiet']} left alone, "
          f"{count['private', 'review'] + count['private', 'flagged']} false alarms\n")
    show = rows if "--all" in sys.argv else [r for r in rows if r[0]]
    print("All cases:" if "--all" in sys.argv else "Mistakes:")
    for wrong, label, name, share, got in show:
        print(f"  {'WRONG' if wrong else 'ok   '} {label:9} {got:8} {name}  ({share})")


if __name__ == "__main__":
    main()
