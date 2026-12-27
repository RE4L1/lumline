# Lumline — the local part

This is the small program that [Legends Enhanced](https://github.com/RE4L1/legends-enhanced) runs on your PC while
you play Rayman Legends online. `version.dll` downloads it from this repository's releases (signed, SHA-256 checked),
starts it with the game and stops it when the game closes.

It listens only on `127.0.0.1` (your own PC), answers the game's original online requests, and passes the challenge,
leaderboard, ghost and friends requests to the Lumline service. What it sends and receives, and the code that does
it, is listed in [SECURITY.md](https://github.com/RE4L1/legends-enhanced/blob/main/SECURITY.md).

| File | What it does |
|---|---|
| `logger.py` | Starts everything; the local web endpoints the game and the overlay (F1) use |
| `relay.py` | Answers the game's online requests and forwards them to Lumline |
| `cloud.py` | The connection to the Lumline service (`rl-server.lumline.workers.dev`) |
| `auth.py` | Sign-in: the Steam ticket, or linking Steam / Discord in your browser |
| `accounts.py` | Your local profiles and their Lumline sign-in |
| `prudp.py` | The game's network protocol (packet format) |
| `integrity.py` | Checks files against their SHA-256 |
| `folder_icon.py` | The icon of the server folder |
| `TERMS.txt` | The Terms you accept in the first-start window |

The installed copy lives in `%USERPROFILE%\.rl-server`; those are the same plain Python files, so you can read
exactly what runs.

Rayman, Rayman Legends and Ubisoft are trademarks of Ubisoft Entertainment. No game files are included here: the mod
pack downloads its mods from GameBanana, and Lumline needs your own copy of the game.
