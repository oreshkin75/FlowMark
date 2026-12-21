# Building FlowMark

The Windows x64 release uses Rust 1.100.1 (`x86_64-pc-windows-gnu`) and LLVM-MinGW x64. Put Cargo, `x86_64-w64-mingw32-clang.exe`, `windres.exe` and `dlltool.exe` on PATH. Run these commands in PowerShell from the repository root.

```powershell
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = "x86_64-w64-mingw32-clang.exe"
cargo rustc --release --locked -- -C linker=x86_64-w64-mingw32-clang.exe -C link-self-contained=yes
```

The executable is `target\release\FlowMark.exe`. WinUI 3 requires the x64 Windows App Runtime 1.8 or a compatible 2.x runtime. The resource script also supports MSVC with the Windows SDK resource compiler on PATH.

## Checks

- `cargo test --locked` runs the standard tests. Registry tests use isolated temporary keys under the current user.
- `target\release\FlowMark.exe --smoke` loads both languages and the DSCP settings panel, writes `smoke.log` and closes. It does not change machine policies or restart the computer.
- The ignored tests cover the local GPO reader, offline Npcap filters and live traffic. Only run live tests with an explicitly selected application or test network.

The app uses Rust and WinUI 3. Third-party license notices are in [notices](notices/).
