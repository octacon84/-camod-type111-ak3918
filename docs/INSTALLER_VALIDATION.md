# Installer validation

Build 0f986524 was tested on the AK3918AN development dongle from Windows.
The transport uses the same multipart basename format as the stock HTML client.

| Check | Result |
| --- | --- |
| Installer simulated HTTP cases | 13 passed |
| Complete transfer and checksum confirmation | Passed |
| Removal | CAMOD to 20260813091900CA, boot marker changed |
| Installation | CA to 20260813091900CAMOD, boot marker changed |
| Additional restart | CAMOD retained on the following boot |
| Public installer assembly | Client, payload and both packages byte-identical to device-tested candidate |
| macOS execution | Pending |
| Quiet profile `0f986524` in the car | Owner-confirmed working perfectly in SEAT Leon Mk3, MIB2 High Harman and Virtual Cockpit |

The validated package was 1,351,680 bytes with SHA-256
`b3e8af050320c30378da3aa25cd058dd5878af7bab3b1014ce80c551305366c1`.
The device was left running CAMOD. Daybreak and partition flashing were unused.
The owner subsequently confirmed that the same quiet build `0f986524` has
already been tested in their car and works perfectly. This records the owner's
real-world result alongside the installer and boot checks. No new binaries
were introduced by the installation and rollback test. Test duration and
coverage across other vehicles were not specified.
