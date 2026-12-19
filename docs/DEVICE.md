# Device compatibility and vehicle checks

Check the installed system version on the dongle's web status page.
Power the dongle outside the car, connect your computer to its Wi-Fi, then open
`http://192.168.200.1` in the browser. This compatibility check is the same on
Windows and macOS.

The supported stock base is `20260813091900CA` with protocol version
`20260723224010`, platform `AK3918AN` and customization `suding`.
If the system version is `20260813091900CAMOD`, CAMOD is already present.
The available update name alone cannot establish compatibility.

The Type111 libraries are built for the exact vendor application and system
components used during development. A matching version label is only the first
check. Use a vendor-supported deployment and recovery workflow for the exact
hardware and firmware, where available.

After a supported installation, test the center display and audio in the car.
Select CarPlay maps in the Virtual Cockpit and verify the secondary map display.
Try switching to the built-in maps, waiting several minutes, then switching back.
Also check the Virtual Cockpit while the head unit shows another vehicle screen.
An active route is optional for checking whether the map appears.
If the phone session ends completely, a dongle restart may be needed to restore
the secondary map display.
