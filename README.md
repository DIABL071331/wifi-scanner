# Wi-Fi Scanner

A Windows desktop app for viewing devices connected to your **own local network**.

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

- Windows 10 or Windows 11.
- Python 3.10 or later.
- Npcap installed (required by Scapy on Windows).
- Administrator privileges may be needed for packet capture / ARP discovery.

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
   py src/wifi_scanner.py
   ```

## Build the Windows executable

Install PyInstaller:

```powershell
py -m pip install pyinstaller
```

Build:

```powershell
py -m PyInstaller --onefile --windowed --name WiFi-Scanner src/wifi_scanner.py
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
