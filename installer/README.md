# Install or remove CAMOD

This installer supports the exact development base shown below.

| Field | Required value |
| --- | --- |
| Platform | `AK3918AN` |
| Customization | `suding` |
| Stock system version | `20260813091900CA` |
| Internal protocol version | `20260723224010` |
| Installed CAMOD version | `20260813091900CAMOD` |

It uses the stock updater's multipart protocol with plain basenames.
Installation replaces the application directory. Pairing and personal settings
are preserved. Use a stock compatible base with no other application mods.
If CAMOD is already present, the installer refuses another installation.

## Prepare on Windows or macOS

Download and extract the complete repository using **Code → Download ZIP**.
Install Python 3.10 or later before joining the dongle's Wi-Fi.
Obtain the exact vendor application archive `ak_202610081659.tar` separately.
It must have SHA-256
`a4ee31452833cc38cf4a3839adaa75b9b34fd0a9d2ed006e0c9b34ae7539dba3`.
The preparer checks its contents and checksum. The repository excludes the
vendor application.

Open a terminal in the extracted repository folder. On Windows, click the
File Explorer address bar, type `powershell`, and press Enter. On macOS, open
Terminal, type `cd ` followed by a space, drag the extracted repository folder
from Finder into Terminal, then press Return.

Windows:

```powershell
py -3 installer/make_installer.py --original "C:/path/to/ak_202610081659.tar"
```

macOS:

```sh
python3 installer/make_installer.py --original "/path/to/ak_202610081659.tar"
```

Replace the example path with the actual location of the vendor archive.
Preparation creates a new `camod-installer` folder, including complete install
and removal packages. Keep it for recovery. Preparation works offline.

## Connect and install

Power the dongle from a stable USB supply outside the car and temporarily
disconnect the iPhone from it. Connect your computer to the dongle's Wi-Fi.
Run each command separately and continue only if it completes successfully.

Windows:

```powershell
py -3 camod-installer/camod.py status
py -3 camod-installer/camod.py install
```

macOS:

```sh
python3 camod-installer/camod.py status
python3 camod-installer/camod.py install
```

Confirm by typing `INSTALL`. Keep power connected. The dongle reboots after
the application update is confirmed. Rejoin its Wi-Fi if required. Wait for
`CAMOD INSTALLED` and version `20260813091900CAMOD`.

## Remove CAMOD

Keep the dongle powered outside the car and connect to its Wi-Fi. From the
same repository folder, use one of these commands.

Windows:

```powershell
py -3 camod-installer/camod.py remove
```

macOS:

```sh
python3 camod-installer/camod.py remove
```

Confirm by typing `REMOVE`. The application returns to the matching stock
version `20260813091900CA`. Other application mods from before CAMOD are
not restored. If you have lost the prepared folder, recreate it from this
repository and the exact original archive before starting removal.

## Errors and validation

An incompatible version stops the operation before uploading. If application
or boot confirmation fails, keep `RESULTADO.json` and the complete prepared
folder. Recheck the computer's Wi-Fi. Avoid automatic update retries. Use the
removal procedure once the device responds if recovery is needed.

The original Windows installer passed 13 simulated tests. The plain-basename
transport has been verified for upload, removal, installation and persistent
CAMOD activation on the development dongle from Windows. The bundled
application and libraries are identical to the earlier verified build.
macOS installation remains untested. In-car validation of the quiet build
`0f986524` remains pending. See the [vehicle checks](../docs/DEVICE.md).

Keep `camod-installer`, its cache, result files and device backups private.
