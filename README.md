# Lumline

Lumline is the online part of [Legends Enhanced](https://github.com/RE4L1/legends-enhanced) for Rayman Legends:
daily and weekly challenges, leaderboards, ghosts and friends. It runs only on the Steam version of the game with a
genuine Ubisoft Connect.

This repository holds the part that runs on your PC, inside `version.dll`:

| File | What it does |
|---|---|
| `lumrelay.cpp` | Answers the game's own online requests inside the game (its sign-in, its network protocol, ghost files) and passes the rest to the Lumline service. Listens only on `127.0.0.1`. |
| `TERMS.txt` | The Terms you accept in the overlay's Lumline section (F1 > Online), once. |
| `tests/lumrelay/` | A test that plays the game's side of the protocol against a local copy of the service. |

Every connection it makes is listed in
[SECURITY.md](https://github.com/RE4L1/legends-enhanced/blob/main/SECURITY.md). The Lumline service itself is not
public.

**Licence: view only.** You may read this code to check what it does; you may not copy, change or reuse it. See
[LICENSE](LICENSE).

Rayman, Rayman Legends and Ubisoft are trademarks of Ubisoft Entertainment. No game files are included here.
