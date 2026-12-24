# CAMOD Type111 for Anyka AK3918

CAMOD enables the CarPlay secondary map display on compatible head units.
It targets the Anyka AK3918AN dongle with the `suding` customization.
The development vehicle was a SEAT Leon Mk3 with MIB2 High Harman and Virtual Cockpit.

| Compatibility item | Required value |
| --- | --- |
| Dongle platform | `AK3918AN` |
| Customization | `suding` |
| Stock system version | `20260813091900CA` |
| Internal protocol version | `20260723224010` |
| CAMOD version shown after installation | `20260813091900CAMOD` |
| CAMOD build | `0f986524` |

`ak_202610081659.tar` identifies the vendor application archive used during
development. The system version shown on your dongle identifies the firmware
base. Check both the system and protocol versions when assessing compatibility.

The owner has tested CAMOD build `0f986524` in their SEAT Leon Mk3 with MIB2
High Harman and Virtual Cockpit and reports that it works perfectly in the car.
This is the quiet profile, with CAMOD diagnostic capture and continuous logging
disabled. The same application and library binaries were retained through the
subsequent installer validation. Installation, removal, reinstallation and
persistence were verified on the physical dongle from Windows. Installation
from macOS remains untested. The owner's report covers their own vehicle and
setup.

- [Build and verify the libraries](docs/BUILD.md)
- [Install or remove CAMOD on Windows and macOS](installer/README.md)
- [Compatibility and vehicle checks](docs/DEVICE.md)

The [installer guide](installer/README.md) provides preparation, installation and
removal commands. The client uses the stock updater's plain-basename format.
This transport passed real removal, installation and persistence tests on the
development dongle from Windows. Use the [verified vendor download instructions](installer/README.md#get-the-original-vendor-archive)
to obtain the required application archive before preparing the installer. The [release folder](release/) contains
the CAMOD libraries and their checksum.

CAMOD is distributed under the [GNU General Public License, version 3](LICENSE).
The corresponding source and build instructions are included in this repository.
The vendor firmware and application are excluded from this distribution.
