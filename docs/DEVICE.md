# Installation status, compatibility and recovery

**CAMOD `0f986524` is owner-confirmed working perfectly in the development
vehicle. The public installation and rollback procedure has been verified
on the development dongle from Windows.**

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

The archive contains the libraries used by the installer. Continue with the
[installation guide](../installer/README.md) after checking compatibility.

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

The inspected stock web client uploads update data using plain file basenames.
A candidate client now uses that same upload format. Its 13 simulated installer
tests pass. An additional multipart test verifies basename-only requests and
rejection of path components before any request.

An upload-only test on the development dongle transferred the complete
1,351,680-byte application package and received a successful integrity
confirmation. Its SHA-256 was
`b3e8af050320c30378da3aa25cd058dd5878af7bab3b1014ce80c551305366c1`.
The device retained `20260813091900CAMOD`, its protocol version and its boot
marker after the transfer. Applying the package and rebooting were outside the
scope of this test.

The plain-basename client subsequently passed a complete removal and
installation cycle on the development dongle from Windows. Removal restored
`20260813091900CA` on a new boot. Installation restored
`20260813091900CAMOD` on another new boot. An additional reboot confirmed
persistent CAMOD activation. The application and libraries match the earlier
verified build byte for byte.

Follow the [installation and removal guide](../installer/README.md). It
explains how to assemble the installer locally from this repository and the
separately obtained, checksum-verified vendor archive. The assembled files
and complete install/removal packages match the device-tested candidate.
The owner confirms that this same quiet build works perfectly in their SEAT
Leon Mk3 with MIB2 High Harman and Virtual Cockpit. macOS execution remains
untested.

## Vehicle checks after a verified deployment

Confirm image and audio in the center display. Select CarPlay maps in the
Virtual Cockpit. Switch to the built-in maps, wait several minutes, then switch
back. Check the Virtual Cockpit while the head unit shows another vehicle
screen. An active route is optional for checking whether the map appears.
If the phone session ends completely, a dongle restart may be needed to restore
the secondary map display.
