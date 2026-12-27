# Lumline

Lumline is the online part of [Legends Enhanced](https://github.com/RE4L1/legends-enhanced) for Rayman Legends:
daily and weekly challenges, leaderboards, ghosts and friends.

Nothing of Lumline runs on your PC as a separate program any more: `version.dll` answers the game's online requests
inside the game itself and passes them to the Lumline service. That code is in the Legends Enhanced repository,
[version_proxy/lumrelay.cpp](https://github.com/RE4L1/legends-enhanced/blob/main/version_proxy/lumrelay.cpp), and every
connection it makes is listed in [SECURITY.md](https://github.com/RE4L1/legends-enhanced/blob/main/SECURITY.md).

This repository keeps `TERMS.txt`, the Terms you accept in the first-start window. The earlier local server (Python)
is in this repository's history.

Rayman, Rayman Legends and Ubisoft are trademarks of Ubisoft Entertainment. No game files are included here: the mod
pack downloads its mods from GameBanana, and Lumline needs your own copy of the game.
