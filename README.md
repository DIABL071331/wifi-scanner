# Wi-Fi Scanner

A cross-platform desktop app for Windows and Linux (including Kali Linux). for viewing devices connected to your **own local network**.

## Features

- Discover devices on the local network using ARP.
- Display local IP and MAC addresses, host names, and vendor information when available.
- Check a small, predefined set of common TCP ports on discovered local devices.
- Track devices appearing and disappearing between scans.
- Rename devices, mark devices as trusted, and export history to CSV.
- Optional system-tray icon and notifications.
- Store scan history locally in `devices.json`.

## Important: authorized use only

Use this application only on a network you own or have explicit permission to administer. It is intended for local network inventory and troubleshooting, not for scanning networks belonging to other people or organizations.

The application sends ARP discovery traffic on the local network and attempts connections to a predefined list of ports on discovered devices. It does not attempt to log in, exploit services, or collect passwords. Network information and history are saved locally in `devices.json`; CSV export is initiated by the user.

## Requirements

- Windows 10 or Windows 11, or a Linux desktop (including Kali Linux).
- Python 3.10 or later when running from source.
- On Windows: Npcap installed (required by Scapy).
- On Linux: root privileges may be needed for ARP packet discovery. The Linux release does not install system packages automatically.

## Run from source

1. Install Python.
2. Install Npcap from its official website: https://npcap.com/
3. Open Command Prompt in the project folder.
4. Install dependencies:

   ```powershell
   py -m pip install -r requirements.txt
   ```

5. Run:

   ```powershell
   py wifi_scanner12.py
   ```

## Build the Windows executable

Install PyInstaller:

```powershell
py -m pip install pyinstaller
```

Build:

```powershell
py -m PyInstaller --onefile --windowed --name WiFi-Scanner wifi_scanner12.py
```

The executable will be created at `dist/WiFi-Scanner.exe`.

Npcap still needs to be installed on the target Windows computer. The app writes `devices.json` next to the executable (or next to the source file when run from Python).

## Contributing

Issues and pull requests are welcome. Please:
- Describe the change and how it was tested.
- Keep network discovery limited to authorized local networks.
- Do not add credential collection, exploitation, stealth, or unauthorized scanning features.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

## Run on Kali Linux from source

Open a terminal in the project folder and run:

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-tk
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
sudo --preserve-env=DISPLAY,XAUTHORITY .venv/bin/python wifi_scanner12.py
```

If the GUI does not open under sudo, use the Kali desktop's authorized root-capability workflow or run the app in a terminal session that has permission to create raw network sockets. Do not scan networks without permission.

## Linux release

Download the `wifi_scanner12` file from the GitHub Releases page. On Kali Linux, open a terminal in the download folder and run:

```bash
chmod +x wifi_scanner12
sudo ./wifi_scanner12
```

On Linux, app data is saved in `~/.local/share/wifi-scanner/devices.json` for the invoking user. The Linux build is currently provided for x86_64 Linux; it is not an AppImage and may depend on the target system's glibc and desktop libraries.
