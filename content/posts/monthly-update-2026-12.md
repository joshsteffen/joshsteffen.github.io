---
title: "December 2026"
date: 2026-12-01
type: posts
tags:
  - Monthly Update
---

It is now December. What follows is a collection of select things to which I have been up.

## Android

My friend [Krishna](https://krsh732.github.io/) and I have been trying our hands at some Android vulnerability research. The fact that the potential attack surface is huge is encouraging, though there is a fear that we'll we find something only for some AI agent to have beaten us to the punch.

We're currently looking at a closed-source APK with [JADX](https://github.com/skylot/jadx) and synchronizing our deobfuscated names with the [jadx-collaboration](https://github.com/interruptlabs/jadx-collaboration) plugin. Overall it works pretty well, though surprisingly there is no "go to implementation" functionality, so we used the [jadx-script-kotlin](https://github.com/jadx-decompiler/jadx-script-kotlin) plugin and hacked up a script to add it. It looks like there is now a [pull request](https://github.com/skylot/jadx/pull/3108) implementing this in JADX itself, so hopefully that will be merged soon.

We also have a nice dynamic instrumentation workflow set up now that launches the emulator if needed, loads a snapshot with a [Frida](https://frida.re/) server running, and injects whatever hooks we need.

## Hangover

For reasons, I wanted to run some old text-to-speech voices for x86 Windows on an AArch64 Linux server. On x86 Linux they run fine under Wine after installing the Microsoft Speech API via `winetricks speechsdk`, and I found that [Hangover](https://github.com/AndreRH/hangover) works very nicely for bringing them over to AArch64. To keep everything headless, I'm using the command line version of [Balabolka](https://www.cross-plus-a.com/balabolka.htm) and setting the environment variable `WINEDLLOVERRIDES=mscoree=d` to skip the "Wine Mono Installer" popup on the first run.

I guess that about sums it up. See you next year.
