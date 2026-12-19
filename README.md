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

The user confirmed the Type111 base build `db40f283` in the car. Build
`0f986524` disables CAMOD diagnostics and retains the Type111 protocol and media
logic from that base. Installation, removal, reinstallation and persistence
were verified on the physical dongle from Windows. An in-car test of
`0f986524` and an installation test from macOS are pending.

- [Build and verify the libraries](docs/BUILD.md)
- [Check compatibility and prepare for vehicle testing](docs/DEVICE.md)

The GitHub release assets contain the two ARM libraries and a checksum file.
They are components for integration by a supported deployment method.
A public installation and recovery workflow still needs validation. OEM
firmware, OEM application files and private test data are excluded.

CAMOD is distributed under the [GNU General Public License, version 3](LICENSE).
The corresponding source and build instructions are included in this repository.
The vendor firmware and application are excluded from this distribution.
