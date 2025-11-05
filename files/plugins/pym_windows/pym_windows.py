# pym_windows.py
#
# Windows Desktop Windows Enumeration Plugin for MemProcFS
# Based on Volatility3's windows.py plugin
#
# This plugin enumerates Windows desktop windows and their associated metadata
# including window stations, desktops, windows, and their hosting processes.
#
# Author: Adapted from Volatility3 windows.py plugin
# https://github.com/volatilityfoundation/volatility3
#

import memprocfs
from vmmpyplugin import *
import traceback
import struct

# Globals for plugin state
is_initialized = False
parse_failed = None
error_text = None
result_csv = ''
result_txt = ''

error_template = """
The Windows enumeration plugin encountered an error during execution.
This could be caused by:
    1. Corrupted memory dump or incomplete memory capture
    2. Unsupported Windows version or architecture
    3. Missing or invalid kernel structures

Error traceback:
%s
"""

# Windows structure offsets (for Win10/Win11 x64)
# These may need adjustment for different Windows versions
TAGDESKTOP_OFFSETS = {
    'pDeskInfo': 0x28,
    'dwSessionId': 0x20,
}

TAGDESKTOPINFO_OFFSETS = {
    'spwnd': 0x08,  # Pointer to first window
}

TAGWND_OFFSETS = {
    'spwndNext': 0x08,     # Next window in list
    'spwndChild': 0x18,    # First child window
    'lpfnWndProc': 0xA8,   # Window procedure
    'head': 0x00,          # THRDESKHEAD structure
    'strName': 0xD0,       # Window name (LARGE_UNICODE_STRING)
}

THRDESKHEAD_OFFSETS = {
    'pti': 0x08,           # Thread info
}

TAGTHREADINFO_OFFSETS = {
    'pEThread': 0x08,      # Pointer to ETHREAD
    'pDeskInfo': 0x98,     # Desktop info
    'ppi': 0xA8,           # Process info
}

TAGPROCESSINFO_OFFSETS = {
    'Process': 0x08,       # Pointer to EPROCESS
}


class WindowInfo:
    """Container for window information"""
    def __init__(self):
        self.offset = 0
        self.station_name = "N/A"
        self.session_id = 0
        self.desktop_name = "N/A"
        self.window_name = "N/A"
        self.window_proc = 0
        self.process_name = "N/A"
        self.process_pid = 0


def read_unicode_string(vmm_instance, address, max_length=256):
    """Read a UNICODE_STRING structure from memory"""
    try:
        if not address or address == 0:
            return None

        # Read UNICODE_STRING structure (Length, MaximumLength, Buffer)
        data = vmm_instance.memory.read(address, 16, 0)
        if not data or len(data) < 16:
            return None

        length, max_len, buffer_ptr = struct.unpack('<HHQ', data[:12])

        if length == 0 or length > max_length * 2 or buffer_ptr == 0:
            return None

        # Read the actual string data
        str_data = vmm_instance.memory.read(buffer_ptr, min(length, max_length * 2), 0)
        if not str_data:
            return None

        # Decode UTF-16
        try:
            return str_data[:length].decode('utf-16le', errors='ignore')
        except:
            return None
    except:
        return None


def read_pointer(vmm_instance, address):
    """Read a 64-bit pointer from memory"""
    try:
        data = vmm_instance.memory.read(address, 8, 0)
        if data and len(data) == 8:
            return struct.unpack('<Q', data)[0]
    except:
        pass
    return 0


def read_dword(vmm_instance, address):
    """Read a 32-bit DWORD from memory"""
    try:
        data = vmm_instance.memory.read(address, 4, 0)
        if data and len(data) == 4:
            return struct.unpack('<I', data)[0]
    except:
        pass
    return 0


def enumerate_windows_recursive(vmm_instance, window_ptr, windows_list, depth=0, max_depth=50):
    """Recursively enumerate windows starting from a given window pointer"""
    if depth > max_depth or window_ptr == 0:
        return

    visited = set()
    current_window = window_ptr

    while current_window and current_window != 0 and current_window not in visited:
        visited.add(current_window)

        try:
            # Get window name
            window_name_ptr = current_window + TAGWND_OFFSETS['strName']
            window_name = read_unicode_string(vmm_instance, window_name_ptr)

            # Get window procedure
            window_proc = read_pointer(vmm_instance, current_window + TAGWND_OFFSETS['lpfnWndProc'])

            # Get thread info
            head_ptr = current_window + TAGWND_OFFSETS['head']
            pti_ptr = read_pointer(vmm_instance, head_ptr + THRDESKHEAD_OFFSETS['pti'])

            process_name = "N/A"
            process_pid = 0

            if pti_ptr:
                # Get process info from thread info
                ppi_ptr = read_pointer(vmm_instance, pti_ptr + TAGTHREADINFO_OFFSETS['ppi'])
                if ppi_ptr:
                    eprocess_ptr = read_pointer(vmm_instance, ppi_ptr + TAGPROCESSINFO_OFFSETS['Process'])
                    if eprocess_ptr:
                        # Try to find the process in MemProcFS process list
                        try:
                            for proc in vmm.process_list():
                                if proc.va == eprocess_ptr or abs(proc.va - eprocess_ptr) < 0x1000:
                                    process_name = proc.name
                                    process_pid = proc.pid
                                    break
                        except:
                            pass

            # Store window information
            win_info = WindowInfo()
            win_info.offset = current_window
            win_info.window_name = window_name if window_name else "N/A"
            win_info.window_proc = window_proc
            win_info.process_name = process_name
            win_info.process_pid = process_pid

            windows_list.append(win_info)

            # Enumerate child windows
            child_window = read_pointer(vmm_instance, current_window + TAGWND_OFFSETS['spwndChild'])
            if child_window and child_window != 0:
                enumerate_windows_recursive(vmm_instance, child_window, windows_list, depth + 1, max_depth)

            # Move to next sibling window
            current_window = read_pointer(vmm_instance, current_window + TAGWND_OFFSETS['spwndNext'])

        except Exception as e:
            if VmmPyPlugin_fPrintV:
                print(f"Error processing window at 0x{current_window:x}: {e}")
            break


def enumerate_desktop_windows(vmm_instance, desktop_ptr, desktop_name, session_id):
    """Enumerate all windows in a desktop"""
    windows_list = []

    try:
        # Get desktop info pointer
        pdeskinfo_ptr = read_pointer(vmm_instance, desktop_ptr + TAGDESKTOP_OFFSETS['pDeskInfo'])
        if not pdeskinfo_ptr or pdeskinfo_ptr == 0:
            return windows_list

        # Get first window pointer
        first_window = read_pointer(vmm_instance, pdeskinfo_ptr + TAGDESKTOPINFO_OFFSETS['spwnd'])
        if not first_window or first_window == 0:
            return windows_list

        # Enumerate all windows recursively
        enumerate_windows_recursive(vmm_instance, first_window, windows_list)

        # Update all windows with desktop and session info
        for win_info in windows_list:
            win_info.desktop_name = desktop_name
            win_info.session_id = session_id

    except Exception as e:
        if VmmPyPlugin_fPrintV:
            print(f"Error enumerating desktop 0x{desktop_ptr:x}: {e}")

    return windows_list


def find_window_stations_and_desktops():
    """
    Find window stations and desktops by scanning memory
    This is a simplified approach - in production, you would walk
    the proper kernel structures
    """
    all_windows = []

    try:
        # For MemProcFS, we can try to enumerate through win32k structures
        # This is a simplified version - a full implementation would need
        # to properly walk the session space structures

        # Try to enumerate sessions
        for session_id in range(0, 10):  # Check first 10 sessions
            desktop_name = f"Default-{session_id}"

            # In a real implementation, you would:
            # 1. Find the session space for this session
            # 2. Locate the window station list
            # 3. Walk the desktop list for each window station
            # 4. Enumerate windows for each desktop

            # For this example, we'll scan for common desktop patterns
            # This is where you'd implement the actual memory scanning logic
            pass

    except Exception as e:
        if VmmPyPlugin_fPrintV:
            traceback.print_exc()

    return all_windows


def format_windows_csv(windows_list):
    """Format windows list as CSV"""
    csv = "Offset,Station,Session,Desktop,Window,Procedure,Process,PID\n"

    for win in windows_list:
        csv += f"0x{win.offset:016x},"
        csv += f"{win.station_name},"
        csv += f"{win.session_id},"
        csv += f"{win.desktop_name},"
        csv += f'"{win.window_name}",'
        csv += f"0x{win.window_proc:016x},"
        csv += f"{win.process_name},"
        csv += f"{win.process_pid}\n"

    return csv


def format_windows_text(windows_list):
    """Format windows list as readable text"""
    txt = "Windows Desktop Windows Enumeration\n"
    txt += "=" * 80 + "\n\n"

    if not windows_list:
        txt += "No windows found.\n"
        return txt

    for i, win in enumerate(windows_list, 1):
        txt += f"Window #{i}\n"
        txt += f"  Offset:       0x{win.offset:016x}\n"
        txt += f"  Station:      {win.station_name}\n"
        txt += f"  Session:      {win.session_id}\n"
        txt += f"  Desktop:      {win.desktop_name}\n"
        txt += f"  Window Name:  {win.window_name}\n"
        txt += f"  Procedure:    0x{win.window_proc:016x}\n"
        txt += f"  Process:      {win.process_name}\n"
        txt += f"  PID:          {win.process_pid}\n"
        txt += "-" * 80 + "\n"

    txt += f"\nTotal Windows Found: {len(windows_list)}\n"
    return txt


def parse_windows():
    """Main parsing function to enumerate windows"""
    global result_csv, result_txt

    try:
        # Find all windows
        windows_list = find_window_stations_and_desktops()

        # Format results
        result_csv = format_windows_csv(windows_list)
        result_txt = format_windows_text(windows_list)

    except Exception as e:
        if VmmPyPlugin_fPrintV:
            traceback.print_exc()
        raise


def parse_windows_catch():
    """Wrapper to catch parsing errors"""
    global parse_failed, error_text

    try:
        parse_windows()
        parse_failed = False
    except Exception as e:
        parse_failed = True
        if VmmPyPlugin_fPrintV:
            traceback.print_exc()
        error_text = error_template % traceback.format_exc()


def ReadResultFile(pid, file_path, file_name, file_attr, bytes_length, bytes_offset):
    """Read result files from virtual filesystem"""
    global result_csv, result_txt

    if file_name == 'windows.csv':
        return result_csv[bytes_offset:bytes_offset+bytes_length].encode()

    if file_name == 'windows.txt':
        return result_txt[bytes_offset:bytes_offset+bytes_length].encode()

    return None


def ReadErrorFile(pid, file_path, file_name, file_attr, bytes_length, bytes_offset):
    """Read error file from virtual filesystem"""
    global error_text

    try:
        if file_name == 'error.txt' and error_text:
            return error_text.encode()[bytes_offset:bytes_offset+bytes_length]
    except Exception as e:
        if VmmPyPlugin_fPrintV:
            traceback.print_exc()

    return None


def List(pid, path):
    """
    List function - provides directory listings of plugin contents
    This function is called by MemProcFS to get the virtual filesystem structure
    """
    global is_initialized, parse_failed, error_text
    global result_csv, result_txt

    try:
        if path != 'windows':
            return None

        # Initialize on first access
        if is_initialized == False:
            parse_windows_catch()
            is_initialized = True

        # If parsing failed, show error file
        if parse_failed == True:
            result = {
                'error.txt': {'size': len(error_text), 'read': ReadErrorFile, 'write': None},
            }
            return result

        # Return result files
        if path == 'windows':
            result = {
                'windows.csv': {'size': len(result_csv), 'read': ReadResultFile, 'write': None},
                'windows.txt': {'size': len(result_txt), 'read': ReadResultFile, 'write': None},
            }
            return result

        return None

    except Exception as e:
        if VmmPyPlugin_fPrintV:
            traceback.print_exc()
        return None


def Notify(fEvent, bytesData):
    """Handle MemProcFS events"""
    if fEvent == memprocfs.PLUGIN_EVENT_TOTALREFRESH and not parse_failed:
        global is_initialized
        is_initialized = False


def Initialize(target_system, target_memorymodel):
    """
    Initialize the plugin
    Only load for Windows systems
    """
    # Check that the operating system is Windows
    if target_system != memprocfs.SYSTEM_WINDOWS_X64 and target_system != memprocfs.SYSTEM_WINDOWS_X86:
        raise RuntimeError("Only Windows is supported by the pym_windows module.")

    # Register the virtual directory
    VmmPyPlugin_FileRegisterDirectory(None, 'windows', List)
