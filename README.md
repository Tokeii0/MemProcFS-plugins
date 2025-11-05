Plugins for MemProcFS
===============================
This repository contains various non-core plugins for [MemProcFS - The Memory Process File System](https://github.com/ufrisk/MemProcFS).

Plugins range from non-core plugins to plugins that have offensive capabilities - such as _pypykatz_. Please find a short description for each plugin below:

## pypykatz regsecrets

#### Author:
Tamas Jos ([@skelsec](https://twitter.com/SkelSec)) , info@skelsec.com , https://github.com/skelsec/

#### Overview:
_regsecrets_ for MemProcFS exposes mimikatz functionality in the folder `/py/regsecrets/` in the file system root provided that the target is a supported Windows system. Functionality includes retrieval NTLM hashes for local accounts amongst other things.
<p align="center"><img src="https://raw.githubusercontent.com/wiki/ufrisk/MemProcFS-plugins/resources/p_regsecrets_1.png" height="375"/></p>

#### Installation instructions:
1) Ensure MemProcFS supported version of 64-bit Python for Windows is on the system path (or specify in `-pythonpath` option when starting MemProcFS). NB! embedded Python will not work with _pypykatz_ and _aiowinreg_ since it requires access to Python pip installed packages.
2) Install _pypykatz_ and _aiowinreg_ pip package, in correct python environment, by running `pip install pypykatz aiowinreg`.
3) Copy the _pyregsecrets_ for _MemProcFS_ plugin by copying all files from [`/files/plugins/pym_regsecrets`](https://github.com/ufrisk/MemProcFS-plugins/tree/master/files/plugins/pym_regsecrets) to corresponding folder in MemProcFS - overwriting any existing files there.
4) Start MemProcFS.

#### Last updated: 2021-03-21

## TrueCrypt Cached Passphrase Finder

#### Author:
Adapted from Volatility3 TrueCrypt plugin for MemProcFS

#### Overview:
_truecrypt_ for MemProcFS scans Windows memory dumps to find cached TrueCrypt passphrases. The plugin exposes results in the folder `/py/truecrypt/` in the file system root. When TrueCrypt mounts encrypted volumes, it caches passphrases in kernel memory within the `truecrypt.sys` driver, which this plugin extracts.
<p align="center"><img src="https://github.com/user-attachments/assets/placeholder-truecrypt.png" height="375"/></p>

#### Installation instructions:
1) Ensure MemProcFS supported version of 64-bit Python for Windows is on the system path (or specify in `-pythonpath` option when starting MemProcFS).
2) Copy the _truecrypt_ plugin files from [`/files/plugins/pym_truecrypt`](https://github.com/ufrisk/MemProcFS-plugins/tree/master/files/plugins/pym_truecrypt) to corresponding folder in MemProcFS - overwriting any existing files there.
3) Start MemProcFS with a memory dump containing TrueCrypt activity.
4) Access results in `/py/truecrypt/passphrases.txt`.

#### Features:
- Scans `truecrypt.sys` kernel module for cached passphrases
- Validates passphrases (5-64 characters, printable ASCII)
- Reports memory offsets, lengths, and plaintext passphrases
- Handles incomplete or corrupted memory gracefully

#### Last updated: 2025-01-05
