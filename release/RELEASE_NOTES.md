# CAMOD 0f986524 for Anyka AK3918

This build keeps the Type111 behavior of the vehicle-tested db40f283 base and
disables CAMOD diagnostic capture and continuous logging. It includes two
ARM shared libraries, for stock firmware 20260813091900CA and protocol
version 20260723224010.

The binaries were reproduced and ELF-verified. Installation, removal,
reinstallation and persistence were verified on the development dongle from
Windows. The owner has tested quiet build `0f986524` in their SEAT Leon Mk3
with MIB2 High Harman and Virtual Cockpit and confirms that it works perfectly.
Installation from macOS remains untested.

The accompanying SHA-256 file lets you verify the library ZIP.
The ZIP contains integration components and requires a supported installation
workflow for the exact device. See the repository README and device guide.
