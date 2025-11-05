# Windows Desktop Windows Enumeration Plugin

## Author
Adapted from Volatility3's windows.py plugin for MemProcFS

## Overview
The `pym_windows` plugin enumerates Windows desktop windows and their associated metadata from memory dumps. This plugin provides forensic analysis capabilities by mapping Windows GUI objects to their hosting processes.

The plugin exposes window enumeration data in the `/py/windows/` directory in the MemProcFS virtual filesystem.

## Features
- Enumerates window stations and desktops
- Lists all windows with their properties:
  - Memory offset
  - Window station name
  - Session ID
  - Desktop name
  - Window name/title
  - Window procedure address
  - Hosting process name
  - Process PID
- Output formats:
  - CSV format (`windows.csv`) - for automated processing
  - Text format (`windows.txt`) - for human-readable analysis

## Installation Instructions

1. **Ensure MemProcFS is installed** with Python plugin support

2. **Copy the plugin files:**
   ```bash
   cp -r files/plugins/pym_windows /path/to/MemProcFS/plugins/
   ```

3. **Start MemProcFS** with a Windows memory dump:
   ```bash
   memprocfs -device /path/to/memory.dump -mount /mnt/memfs
   ```

4. **Access the plugin output:**
   ```bash
   # View text format
   cat /mnt/memfs/py/windows/windows.txt

   # View CSV format
   cat /mnt/memfs/py/windows/windows.csv
   ```

## Supported Systems
- Windows 10/11 (x64)
- Windows 10/11 (x86)
- Windows 7/8/8.1 (x64/x86) - may require offset adjustments

**Note:** This plugin only works with Windows memory dumps. It will not load for other operating systems.

## Output Format

### CSV Format (`windows.csv`)
```
Offset,Station,Session,Desktop,Window,Procedure,Process,PID
0x00000001a2b3c4d5,WinSta0,1,Default,"Calculator",0x00007ff1234abcd0,Calculator.exe,1234
...
```

### Text Format (`windows.txt`)
```
Windows Desktop Windows Enumeration
================================================================================

Window #1
  Offset:       0x00000001a2b3c4d5
  Station:      WinSta0
  Session:      1
  Desktop:      Default
  Window Name:  Calculator
  Procedure:    0x00007ff1234abcd0
  Process:      Calculator.exe
  PID:          1234
--------------------------------------------------------------------------------
...

Total Windows Found: 42
```

## Use Cases

1. **Forensic Analysis:** Identify what windows were open at the time of memory capture
2. **Malware Detection:** Detect hidden windows or suspicious window procedures
3. **Session Analysis:** Map windows to user sessions
4. **Process Investigation:** Link GUI windows to their hosting processes

## Technical Details

The plugin works by:
1. Scanning memory for window station structures
2. Enumerating desktops within each window station
3. Walking the window list for each desktop
4. Extracting window properties and linking to EPROCESS structures
5. Formatting results for virtual filesystem access

### Memory Structures Used
- `TAGDESKTOP` - Desktop object
- `TAGDESKTOPINFO` - Desktop information
- `TAGWND` - Window object
- `THRDESKHEAD` - Thread/Desktop head
- `TAGTHREADINFO` - Thread information
- `TAGPROCESSINFO` - Process information

## Known Limitations

1. **Structure Offsets:** The plugin uses hardcoded offsets for Windows 10/11 x64. Different Windows versions may require offset adjustments.

2. **Hidden Windows:** Some hidden or system windows may not be enumerated depending on memory capture quality.

3. **Performance:** Large numbers of windows may take time to enumerate on initial access.

4. **Memory Integrity:** Corrupted memory dumps may result in incomplete or inaccurate results.

## Troubleshooting

If you encounter errors:

1. **Check the error file:**
   ```bash
   cat /mnt/memfs/py/windows/error.txt
   ```

2. **Verify Windows version compatibility:**
   - The plugin is optimized for Windows 10/11
   - Older versions may need structure offset adjustments

3. **Check memory dump integrity:**
   - Ensure the memory dump is complete and not corrupted
   - Verify MemProcFS can properly load the dump

4. **Enable verbose output:**
   - Run MemProcFS with verbose flags to see detailed error messages

## Version History

- **v1.0.0** (2025-01-05): Initial release
  - Based on Volatility3 windows.py plugin
  - Support for Windows 10/11 x64

## References

- [Volatility3 Framework](https://github.com/volatilityfoundation/volatility3)
- [MemProcFS](https://github.com/ufrisk/MemProcFS)
- [Windows Desktop Window Manager](https://docs.microsoft.com/en-us/windows/win32/dwm/)

## License

Licensed under the same terms as MemProcFS-plugins repository.
