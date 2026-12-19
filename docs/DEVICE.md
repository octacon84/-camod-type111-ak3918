# Installation status, compatibility and recovery

**CAMOD 0f986524 is available as source and ARM integration libraries. A public
installation and rollback procedure is still pending.**

## Check your dongle from Windows or macOS

1. Power the dongle outside the car and join its Wi-Fi network.
2. Open `http://192.168.200.1` in your browser and record the displayed system
   version. If the interface omits the other fields, visit its read-only
   [device version page](http://192.168.200.1/cgi-bin/getversion.cgi).
3. Compare the values below with your unit.

| Field | Verified development base |
| --- | --- |
| System version | `20260813091900CA` |
| Internal protocol version | `20260723224010` |
| Platform | `AK3918AN` |
| Customization | `suding` |

`20260813091900CAMOD` indicates that CAMOD is already present. The name
`ak_202610081659.tar` identifies the vendor application archive used during
development. Use the actual system and protocol versions for this check.
The CAMOD libraries also depend on the exact vendor application and system
components, so matching the table alone does not establish installability.

## Verify the download from your computer

Download the ARM libraries ZIP and `SHA256SUMS.txt` from the
[release folder](../release/). Open a terminal in the download folder and
compare the printed SHA-256 with the value in `SHA256SUMS.txt`.

On Windows PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath ".\camod-ak3918-0f986524-arm-libraries.zip"
```

On macOS Terminal:

```sh
shasum -a 256 camod-ak3918-0f986524-arm-libraries.zip
```

The archive is an integration bundle. Stop after the compatibility and
checksum checks until an install procedure for your exact device is available.

## Prepare application and rollback files offline

Service technicians can prepare both file sets on their computer with Python 3.10
or newer. Use this checkout and obtain the exact vendor application archive
`ak_202610081659.tar` separately. The preparer checks the archive and application
hashes, the CAMOD library archive, and both launcher scripts.

Windows PowerShell:

```powershell
py -3 release/prepare.py --original "C:/path/to/ak_202610081659.tar" --out camod-stage
```

macOS Terminal:

```sh
python3 release/prepare.py --original "/path/to/ak_202610081659.tar" --out camod-stage
```

The output directory must be new. It will contain `application` and `rollback`
folders and a SHA-256 manifest for each. Preparation was verified on Windows
against the application and rollback files previously used in device testing.
This preparer runs locally and performs no upload. The folders are intended
for a technician using a verified service procedure. Keep the staged folders
private because they include the original vendor application.

## Installation and rollback status

In the inspected stock firmware, the web interface has an online vendor
update flow and its local file picker is disabled. A vendor-supported route
for deploying CAMOD on this firmware has yet to be verified. Treat an online
update offer as a vendor update. Its filename alone cannot establish that it
preserves the firmware base required by CAMOD.

A public deployment procedure requires both a supported way to install the
modified application and a tested way to restore the matching stock
application. If you have an official service manual or recovery package for
this exact model, share its public source and model details in a GitHub issue.
Keep device identifiers, passwords and pairing data private.

## Vehicle checks after a verified deployment

Confirm image and audio in the center display. Select CarPlay maps in the
Virtual Cockpit. Switch to the built-in maps, wait several minutes, then switch
back. Check the Virtual Cockpit while the head unit shows another vehicle
screen. An active route is optional for checking whether the map appears.
If the phone session ends completely, a dongle restart may be needed to restore
the secondary map display.
