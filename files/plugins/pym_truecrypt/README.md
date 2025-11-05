# TrueCrypt Cached Passphrase Finder for MemProcFS

## Author
Adapted from Volatility3 TrueCrypt plugin for MemProcFS

## Overview
This plugin scans Windows memory dumps to find cached TrueCrypt passphrases. When TrueCrypt mounts an encrypted volume, it caches the passphrase in kernel memory within the `truecrypt.sys` driver. This plugin searches for those cached passphrases by analyzing the driver's data section.

The plugin exposes results in the folder `/py/truecrypt/` in the MemProcFS file system.

## How It Works

The plugin:
1. Locates the `truecrypt.sys` kernel module in memory
2. Scans the module's memory for TrueCrypt Password structures
3. Validates potential passphrases against TrueCrypt's constraints:
   - Length: 5-64 characters
   - Character set: Printable ASCII (0x20-0x7E)
   - Structure format: DWORD length + password string + padding
4. Returns all valid passphrases found

## TrueCrypt Password Structure

The plugin searches for the Password structure defined in TrueCrypt source code (`TrueCrypt/Common/Password.h`):

```c
struct Password {
    unsigned __int32 Length;      // 4 bytes
    char Text[MAX_PASSWORD + 1];  // 65 bytes (MAX_PASSWORD = 64)
    char Pad[3];                  // 3 bytes alignment padding
}
```

## Installation Instructions

1. **Ensure Python is available**: MemProcFS requires 64-bit Python for Windows on the system path (or specify using `-pythonpath` option)

2. **Copy the plugin**: Copy all files from `/files/plugins/pym_truecrypt` to the corresponding folder in your MemProcFS installation

3. **Start MemProcFS**: Run MemProcFS with a memory dump that contains TrueCrypt activity
   ```bash
   MemProcFS.exe -device <memory_dump_file>
   ```

4. **Access results**: Navigate to the `/py/truecrypt/` folder in the MemProcFS virtual file system and read `passphrases.txt`

## Usage Example

```bash
# Start MemProcFS with a memory dump
MemProcFS.exe -device memdump.raw -mount M:

# Navigate to the plugin folder
cd M:\py\truecrypt\

# View the results
type passphrases.txt
```

## Output Format

The plugin generates a file `passphrases.txt` with the following format:

```
TrueCrypt Cached Passphrases
================================================================================

Offset              Length   Password
--------------------------------------------------------------------------------
0x00007ffabcd12340  12       MyPassword123
0x00007ffabcd15678  8        Secret99

================================================================================
Total passphrases found: 2
```

## Limitations

- **Windows only**: This plugin only works with Windows memory dumps
- **TrueCrypt must be loaded**: The `truecrypt.sys` driver must be loaded in memory
- **Active mounts**: Passphrases are only cached when volumes are mounted or recently unmounted
- **No encryption**: The plugin only finds cached passphrases, it does not decrypt TrueCrypt volumes

## Use Cases

This plugin is useful for:
- Digital forensics investigations
- Incident response
- Memory analysis of systems with TrueCrypt volumes
- Security research and testing

## Compatibility

- **MemProcFS**: Compatible with MemProcFS v3.7+
- **Python**: Requires Python 3.6+
- **Operating Systems**: Windows (32-bit and 64-bit)
- **TrueCrypt Versions**: All versions that use the standard Password structure

## Technical Notes

The plugin performs efficient scanning by:
- Using DWORD-aligned (4-byte) scanning for performance
- Validating length before attempting to read password data
- Checking all bytes are printable ASCII before reporting
- Handling incomplete or corrupted memory gracefully

## Troubleshooting

**No passphrases found:**
- TrueCrypt may not be running
- No volumes are currently mounted
- Memory dump may be incomplete

**Plugin not loading:**
- Ensure Python is correctly configured in MemProcFS
- Check that all plugin files are in the correct directory
- Verify the memory dump is from a Windows system

**Error messages:**
- Check the `passphrases.txt` file for detailed error information
- Enable verbose mode in MemProcFS with `-v` flag for debug output

## Security Considerations

This tool is intended for legitimate forensics and security research. Always ensure you have proper authorization before analyzing memory dumps or systems.

## References

- [MemProcFS GitHub](https://github.com/ufrisk/MemProcFS)
- [Volatility3 TrueCrypt Plugin](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/truecrypt.py)
- TrueCrypt documentation and source code

## Last Updated
2025-01-05
