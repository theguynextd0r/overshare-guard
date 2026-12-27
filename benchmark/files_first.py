"""First set: 58 files, labelled before the first run. The rules were later improved using these."""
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
