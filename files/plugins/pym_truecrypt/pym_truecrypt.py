# pym_truecrypt.py
#
# TrueCrypt Cached Passphrase Finder for MemProcFS
#
# This plugin scans memory for cached TrueCrypt passphrases by analyzing
# the truecrypt.sys kernel module's data section.
#
# Based on Volatility3 TrueCrypt plugin implementation
# Adapted for MemProcFS by converting Volatility3's approach to MemProcFS API
#
# Author: Adapted for MemProcFS
# Date: 2025
#

import memprocfs
from vmmpyplugin import *
import struct
import traceback

# Global variables for results
is_initialized = False
scan_failed = None
error_text = None
result_passphrases = []

MIN_PASSWORD_LENGTH = 5
MAX_PASSWORD_LENGTH = 64

error_template = """
TrueCrypt plugin encountered an error during scanning.
Possible causes:
    1. TrueCrypt driver (truecrypt.sys) is not loaded in memory.
    2. The memory dump is incomplete or corrupted.
    3. No cached passphrases were found in memory.

Error details:
%s
"""


def is_printable_ascii(byte_val):
    """Check if a byte is printable ASCII (0x20-0x7E)"""
    return 0x20 <= byte_val <= 0x7E


def validate_password(password_bytes):
    """
    Validate that all bytes in the password are printable ASCII characters.
    TrueCrypt passwords are stored as ASCII strings.
    """
    for byte in password_bytes:
        if not is_printable_ascii(byte):
            return False
    return True


def scan_truecrypt_module(module_base, module_size, vmm_instance):
    """
    Scan the TrueCrypt kernel module for cached passphrases.

    The TrueCrypt Password structure (from TrueCrypt/Common/Password.h) is:
    struct Password {
        unsigned __int32 Length;
        char Text[MAX_PASSWORD + 1];  // MAX_PASSWORD = 64
        char Pad[3];  // Alignment padding
    }

    This function scans the module's memory for this pattern.
    """
    passphrases = []

    try:
        # Read the entire module memory
        module_memory = vmm_instance.memory_read(module_base, module_size, 0)

        if not module_memory:
            return passphrases

        # Scan through memory looking for password structures
        # We scan at DWORD (4-byte) aligned offsets
        offset = 0
        while offset < len(module_memory) - 4:
            try:
                # Read potential password length (DWORD, little-endian)
                length = struct.unpack('<I', module_memory[offset:offset+4])[0]

                # Validate length is within TrueCrypt constraints
                if MIN_PASSWORD_LENGTH <= length <= MAX_PASSWORD_LENGTH:
                    # Calculate where the password text should start
                    password_start = offset + 4
                    password_end = password_start + length

                    # Make sure we don't read beyond buffer
                    if password_end + 3 <= len(module_memory):
                        # Extract the password bytes
                        password_bytes = module_memory[password_start:password_end]

                        # Validate all bytes are printable ASCII
                        if validate_password(password_bytes):
                            # Check for null padding after password (3 bytes)
                            padding = module_memory[password_end:password_end+3]

                            # The padding should contain null bytes
                            # (not strictly enforced but typical)
                            try:
                                password_str = password_bytes.decode('ascii')

                                # Calculate the actual address in memory
                                memory_address = module_base + offset

                                passphrases.append({
                                    'offset': memory_address,
                                    'length': length,
                                    'password': password_str
                                })
                            except UnicodeDecodeError:
                                pass

                # Move to next DWORD-aligned position
                offset += 4

            except (struct.error, IndexError):
                offset += 4
                continue

    except Exception as e:
        if VmmPyPlugin_fPrintV:
            print(f"Error scanning module: {e}")
            traceback.print_exc()

    return passphrases


def find_truecrypt_driver(vmm_instance):
    """
    Find the TrueCrypt driver module in memory.
    Returns (module_base, module_size) or (None, None) if not found.
    """
    try:
        # Get list of kernel modules
        kernel_modules = vmm_instance.kernel.maps.module()

        # Look for truecrypt.sys
        for module in kernel_modules:
            module_name = module.get('name', '').lower()
            if 'truecrypt.sys' in module_name or module_name == 'truecrypt.sys':
                return module.get('va'), module.get('size')

    except Exception as e:
        if VmmPyPlugin_fPrintV:
            print(f"Error finding TrueCrypt driver: {e}")
            traceback.print_exc()

    return None, None


def scan_for_passphrases():
    """
    Main scanning function that finds TrueCrypt driver and scans for passphrases.
    """
    global result_passphrases, scan_failed, error_text

    try:
        # Find TrueCrypt kernel driver
        module_base, module_size = find_truecrypt_driver(vmm)

        if module_base is None:
            error_text = "TrueCrypt driver (truecrypt.sys) not found in memory.\n"
            error_text += "Please ensure TrueCrypt is running on the target system.\n"
            scan_failed = True
            return

        if VmmPyPlugin_fPrintV:
            print(f"[TrueCrypt] Found truecrypt.sys at 0x{module_base:x}, size: 0x{module_size:x}")

        # Scan the module for passphrases
        result_passphrases = scan_truecrypt_module(module_base, module_size, vmm)

        if len(result_passphrases) == 0:
            error_text = "No cached TrueCrypt passphrases found in memory.\n"
            error_text += "This is normal if no TrueCrypt volumes are currently mounted.\n"
            scan_failed = False  # Not really a failure
        else:
            scan_failed = False
            if VmmPyPlugin_fPrintV:
                print(f"[TrueCrypt] Found {len(result_passphrases)} passphrase(s)")

    except Exception as e:
        scan_failed = True
        if VmmPyPlugin_fPrintV:
            traceback.print_exc()
        error_text = error_template % traceback.format_exc()


def format_results():
    """Format the results as a text string"""
    if scan_failed and error_text:
        return error_text

    if len(result_passphrases) == 0:
        return "No cached TrueCrypt passphrases found.\n"

    output = "TrueCrypt Cached Passphrases\n"
    output += "=" * 80 + "\n\n"
    output += f"{'Offset':<18} {'Length':<8} {'Password'}\n"
    output += "-" * 80 + "\n"

    for entry in result_passphrases:
        offset_str = f"0x{entry['offset']:016x}"
        length_str = str(entry['length'])
        password = entry['password']
        output += f"{offset_str:<18} {length_str:<8} {password}\n"

    output += "\n" + "=" * 80 + "\n"
    output += f"Total passphrases found: {len(result_passphrases)}\n"

    return output


def ReadResultFile(pid, file_path, file_name, file_attr, bytes_length, bytes_offset):
    """
    Read function for the virtual file system.
    Returns the results as a file.
    """
    if file_name == 'passphrases.txt':
        result = format_results()
        return result[bytes_offset:bytes_offset+bytes_length].encode()

    return None


def List(pid, path):
    """
    List function - provides directory listing of plugin contents.
    This is called by MemProcFS to enumerate files in the plugin directory.
    """
    global is_initialized, scan_failed, error_text, result_passphrases

    try:
        if path != 'truecrypt':
            return None

        # Initialize on first access
        if is_initialized == False:
            scan_for_passphrases()
            is_initialized = True

        # Always return the passphrases.txt file
        result = format_results()

        return {
            'passphrases.txt': {
                'size': len(result),
                'read': ReadResultFile,
                'write': None
            },
        }

    except Exception as e:
        if VmmPyPlugin_fPrintV:
            traceback.print_exc()
        return None


def Notify(fEvent, bytesData):
    """
    Handle notification events from MemProcFS.
    Reset state on total refresh.
    """
    if fEvent == memprocfs.PLUGIN_EVENT_TOTALREFRESH:
        global is_initialized
        is_initialized = False


def Initialize(target_system, target_memorymodel):
    """
    Plugin initialization function.
    Registers the plugin directory in the virtual file system.
    """
    # Check that the operating system is Windows
    if target_system != memprocfs.SYSTEM_WINDOWS_X64 and target_system != memprocfs.SYSTEM_WINDOWS_X86:
        raise RuntimeError("Only Windows is supported by the pym_truecrypt module.")

    # Register the plugin directory
    VmmPyPlugin_FileRegisterDirectory(None, 'truecrypt', List)

    if VmmPyPlugin_fPrintV:
        print("[TrueCrypt] Plugin initialized successfully")
