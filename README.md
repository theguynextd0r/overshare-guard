# Overshare Guard (also known as The Naughty List)

A personal agent that finds Box files shared with too many people, explains the risk in plain English, and checks with Box that the link is really closed after you close it.

Built for Fly.io Hack-mas 2026. It runs on a [Fly.io Sprite](https://fly.io/sprites) and uses the Box connector.

![The Naughty List flagging made-up demo files](docs/naughty-list.png)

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

| | Files scanned | Flagged | Fixed after confirmation | False alarms | Scan time |
|---|---|---|---|---|---|
| Real Box account, fake test files | 3 | 2 | 1 | 0 | 1.03 s and 1.16 s (two runs) |
| Built-in demo, made-up files | 7 | 5 | 1 | 0 | under 0.1 s, no network |

Measured on December 27, 2026. The real account held a fake password file, a fake passport file and a lunch menu. Both risky files were flagged and the lunch menu was not. Scan time does not include the wait for Claude's explanations. This is a small test, so it shows the loop works, not how accurate the rules are on a large account.

20 automated tests: `python3 -m unittest discover tests`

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
- The rules are simple patterns, mostly in English. They will miss things and sometimes flag harmless files.
- File names of flagged items are sent to Claude to write the explanations.

## License

MIT
