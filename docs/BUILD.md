# Build and verify CAMOD

Install Python 3.10 or later and use a complete Zig 0.16.0 distribution.
The build targets ARM Linux musleabi on ARM926EJ-S, with soft-float and
`-nostdlib`. Use a new directory for the output.

Windows PowerShell:

```powershell
py -3 REPRODUCIR.py --zig "C:/path/to/zig.exe" --out "./build-camod"
```

macOS Terminal:

```sh
python3 REPRODUCIR.py --zig "/path/to/zig" --out "./build-camod"
```

Run the command from the repository root. The script checks the hashes of
the frozen sources, builds both libraries with and without symbols, verifies
each ELF pair and compares all four binary hashes to the release profile.
Verify that the output includes `VERIFICADO.json` with
`identical_to_release` set to true.

The release was reproduced with Zig 0.16.0 on Windows. The macOS command
uses the same build script and has yet to be verified on a Mac.
