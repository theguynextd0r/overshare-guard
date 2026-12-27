# Overshare Guard (also known as The Naughty List)

A personal agent that finds Box files shared with too many people, explains the risk in plain English, and checks with Box that the link is really closed after you close it.

**[Watch the 1-minute demo](https://x.com/theguynextd0r/status/2137136973215072541)** | **[Try it live](https://http--swift-red-phoenix--default--theguy-nextdoor.sprites.app)** (made-up files, click anything)

Built for Fly.io Hack-mas 2026, on a [Fly.io Sprite](https://fly.io/sprites) with the **Box connector**, and entered for the Box partner prize.

![The Naughty List flagging made-up demo files](docs/naughty-list.png)

## Why this matters

- **Box, 2019:** researchers found [more than 90 companies](https://techcrunch.com/2019/03/11/data-leak-box-accounts/) exposing data because staff had shared files with public links. The files included [passport photos and bank account numbers](https://www.engadget.com/2019-03-11-box-enterprise-accounts-are-not-as-secure-as-they-should-be.html). This came from how people shared, not from a break-in at Box.
- **Google Drive, 2017 to 2023:** one "anyone with the link" setting left files about [935,779 people](https://www.bleepingcomputer.com/news/security/android-game-devs-google-drive-misconfig-highlights-cloud-security-risks/) viewable for more than six years at the game company Ateam. The company found [no evidence of misuse](https://techradar.com/pro/security/this-company-made-a-significant-google-drive-security-error-that-could-put-a-million-users-at-risk).

Nobody had to break in. The links were simply still open.

## Try it in 2 minutes

**[Open the live demo](https://http--swift-red-phoenix--default--theguy-nextdoor.sprites.app)** and press **Scan my Box**. It uses made-up files, never contacts Box, and runs on its own Sprite with no Box access.

Or run the same demo yourself. You need Python 3.9 or newer and nothing else.

```bash
git clone https://github.com/theguynextd0r/overshare-guard
cd overshare-guard
python3 app.py serve --demo
```

Open http://localhost:8080 and press **Scan my Box**. Yes, you can take the sweater off.

## The Box key never touches the Sprite

```mermaid
flowchart LR
  You -->|confirm| Agent
  subgraph Sprite
    Agent[Overshare Guard<br/>no Box key here]
  end
  Agent -->|request with no key| Gateway[Sprites gateway<br/>holds the Box key]
  Gateway -->|adds the key| Box
  You -->|close the link yourself| Box
```

The connector also refuses sharing changes, and this code only ever sends read requests. So even if the agent were tricked, it could not share or unshare a file through this connector.

## How it works

1. **Rules decide.** Fixed checks look at link settings, file names and text patterns. A folder's public link counts for every file inside it. Only files that are already shared get opened.
2. **AI explains.** Claude Code gets the rule results, never the file contents. It cannot add, remove or downgrade a finding. If it is not available, fixed wording is used and labelled.
3. **You confirm.** The agent opens the file in Box and you close the link.
4. **It checks.** It asks Box again, including every folder above the file. Only then does it say "fixed".

If something cannot be read, it is flagged for you to look at. The agent never calls a file safe. Every action is logged in `data/actions.jsonl`, and matched secrets are never stored.

## Numbers

**Benchmark: 58 labelled, made-up files.** Run it yourself with `python3 benchmark/run.py`.

| | Files | Result |
|---|---|---|
| Sensitive and shared | 35 | 26 flagged as risky, 1 sent to a person to check, **8 missed** |
| Harmless and shared | 17 | 10 left alone, 2 sent to a person to check, **5 false alarms** |
| Not shared by link | 6 | 6 left alone |

This is the first run, with labels written beforehand and no rules changed afterwards. The misses include a password written in a normal sentence, a customer list and a file name in Spanish. The false alarms are file names such as `password-policy.txt` and `river-bank-walk.txt`. I wrote both the rules and the test files, so treat this as a guide, not an independent score.

**Real Box account: 3 fake test files.** Measured on December 27, 2026.

| Files scanned | Flagged | Fixed after confirmation | False alarms | Scan time |
|---|---|---|---|---|
| 3 | 2 | 2 | 0 | 1.03 to 1.44 s over 4 scans |

One other scan failed because the Box gateway returned an error (HTTP 500). The page said "Not checked" instead of claiming there was nothing to find, and the next scan worked. Scan time does not include the wait for Claude's explanations.

## Check every claim

| Claim | How to check it |
|---|---|
| Benchmark numbers | `python3 benchmark/run.py` (add `--all` to see every file) |
| All 20 tests pass | `python3 -m unittest discover tests` |
| The code has no Box key and only sends read requests | [`guard/box.py`](guard/box.py), and the `ReadOnly` test |
| Claude never gets file contents | `_ask_claude` in [`guard/explain.py`](guard/explain.py) |
| Claude cannot change a result or call a file safe | `Explain` tests |
| "Fixed" only appears after Box confirms it, folders above included | `Fix` tests |
| Unreadable files go to a person | `test_unreadable_goes_to_review` |
| Matched secrets are never stored | `test_secret_is_never_kept`, `test_state_and_log_survive_restart` |
| Every action is logged | `python3 app.py log`, or `data/actions.jsonl` after your own scan |
| It works on a real Box account | [The demo video](https://x.com/theguynextd0r/status/2137136973215072541) |

## Run it on your own Box

1. Create a Sprite whose name starts with `overshare-guard`.
2. In the Fly dashboard, open **Sandboxes > Connectors > Box** and set the name prefix to `overshare-guard`.
3. Inside the Sprite, clone this repo and run:

```bash
bash setup.sh YOUR-BOX-CONNECTION-ID
```

Keep that Sprite's web address **private**, which is the default. The page lists your sensitive files and has no login of its own.

Command line: `python3 app.py scan`, `confirm KEY`, `verify KEY`, `false-alarm KEY`, `log`.

For Claude's explanations, run `claude auth login` inside the Sprite. Your Claude login then lives on the Sprite. The Box key does not.

## Limits

- It cannot close links for you. The Box connector does not allow sharing changes.
- It reads plain text files up to 1 MB. Shared PDFs, images and Office files are flagged for review, not read.
- The connector itself has read and upload access to the whole Box account. Read-only is a choice in this code, not a limit on the key.
- It checks shared links, not people invited to folders.
- Company-wide links were tested with simulated data only.
- The rules are simple patterns, mostly in English. They miss things and flag some harmless files, as the benchmark shows.
- File names of flagged items are sent to Claude to write the explanations.

## Inspiration

Sharing a file with a link takes two seconds. Remembering to close it months later almost never happens. I wanted an agent that remembers for me, without giving it the power to make things worse.

## What I learned

- **A limit can be a feature.** The Box connector does not allow sharing changes, so my plan for one-click fixes was out. Having the person close the link, then checking with Box, turned out to be easier to trust.
- **Failing honestly matters.** Box returned an error while I was preparing the demo. "Not checked" was the right answer, and "nothing found" would have been a lie.
- **Three files prove nothing.** My small real test was perfect. The benchmark then found 8 misses and 5 false alarms.

## What's next

- Fix what the benchmark found: passwords inside sentences, customer lists, more languages and fewer false alarms from file names. Then test on new files.
- Read PDFs, images and Office files.
- Check people invited to folders, not only links.
- Close links after confirmation, if the connector allows it one day.

Built with help from Claude.

## License

MIT
