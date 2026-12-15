<h1 align="center">kestro</h1>

<p align="center">
A static x86/x64 disassembler for PE, ELF and raw code.<br>
It only lists code that control flow reaches, so junk bytes and fake branches don't fool it.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#use">Use</a> ·
  <a href="#measured">Measured</a> ·
  <a href="#supports">Supports</a>
</p>

<p align="center">
  <img src="assets/demo.svg" width="860" alt="objdump and kestro side by side on the same three functions, rows lined up by address: objdump decodes junk bytes and a string as instructions, kestro marks them and shows the instructions objdump skipped">
</p>

## Install

Download the Linux or Windows zip from the [latest release](../../releases/latest). The Linux binary is static and runs on any x86-64 Linux.

To build it yourself:

```
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target x86_64-unknown-linux-gnu
```

This is how the release is built: static, linked with glibc (`glibc-static` or `libc6-dev` provides `libc.a`). Without the `RUSTFLAGS` the binary links the system glibc at run time. `--target x86_64-unknown-linux-musl` also gives a static binary, about 10% smaller in memory but up to twice as slow, because musl's allocator and memory copies are slower. Use `--target x86_64-pc-windows-gnu` with mingw-w64 installed for the Windows `.exe`.

## Use

```
kestro app.exe                  whole listing, Intel syntax
kestro app.exe main             one function by name
kestro libfoo.so 0x4a10         the function containing an address
kestro app.exe CreateFileW      every instruction that uses an import
kestro --xrefs app.exe Sleep    every reference to Sleep, with the function it sits in
kestro --list app.exe           one line per function
kestro --info sample.exe        what the file is and what the loader maps
kestro -b --raw 32 --base 0x401000 shellcode.bin
kestro --json app.exe | jq '.lines[] | select(.kind == "junk")'
```

Output is colored and paged on a terminal, and plain text when piped or with `NO_COLOR` set.

<details>
<summary>Every option</summary>

| Option | What it does |
|---|---|
| `-b`, `--bytes` | show the raw bytes of each instruction |
| `--att` | AT&T syntax (default is Intel) |
| `--list` | one line per function: address, size, kind, where the name came from, section and name |
| `--info` | summarise the file, what the loader really maps and where the headers and the loader disagree |
| `--xrefs` | list every call, jump, branch, read and pointer that reaches a function, import, label or address, with the function it sits in and its instruction |
| `--xrefs-from` | list what a function calls, reads and points at, and the jumps that leave it |
| `--check` | print the anomalies and the anti-disassembly findings --info lists, and exit 2 when there are any, 0 when there are none |
| `--json` | write JSON |
| `--jsonl` | write JSON Lines: a header object, then one object per listing line or function, streamed |
| `--raw <32\|64>` | treat the file as raw code of that bitness |
| `--base <addr>` | load address of a raw file (default 0) |
| `--hex <bytes>` | decode these bytes in place of a file, as 64-bit code unless --raw 32 is given |
| `--start-address <addr>`, `--stop-address <addr>` | list only the code from one address up to another |
| `-j`, `--section <name>` | list only one section |
| `--amd` | decode as an AMD CPU does (default is Intel) |
| `--no-pager` | never page the output |
| `--color[=WHEN]` | colour the listing: always, auto or never (default auto, which honours NO_COLOR, CLICOLOR_FORCE and CLICOLOR=0); --color alone means always |
| `-h`, `--help` | show this help |
| `-V`, `--version` | show the version |
| `-v`, `--verbose` | with --version, also the commit and the target |

</details>

### Function list

`--list` prints one tab-separated line per function:

```
# addr	size	kind	src	sect	name
0x00401000	481	fn	auto	.text	sub_401000
0x004014c0	111	handler	auto	.text	sub_4014c0
0x0040155e	6	thunk	imp	.text	kernel32!Process32Next
```

### File summary

`--info` shows what a file is before you read its code:

```
format            PE32+ x86-64 executable, Windows console
runtime           native
entry             0x140001420 in .text: file-backed, executable
tls callbacks     2: 0x1400015c0 (.text), 0x1400015a0 (.text)
code              119 functions, 8008 instructions
anti-disassembly  1 junk byte run
flow notes        1 constant-condition branch, 3 jump tables resolved

sections          address                   memory   file offset   file size  perms  note
  .text           0x140001000               0x7b40         0x400      0x7c00  r-x
  .rdata          0x14000a000                0xea0        0x8200      0x1000  r--
  ...

anomalies         none
```

It also covers imports, exports and overlay, recognises .NET binaries, and says how far the emulator got through the startup code and why it stopped. When the code calls a library function the emulator does not model and that returns a number, the emulator goes on as if the call succeeded, but it tracks that made-up result through the registers. If the code then uses it as a memory address or a jump target, the run stops there and names the function, so a pointer the emulator never had does not end in a fake crash.

## Measured

### Speed

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/speed-dark.svg">
  <img src="assets/speed-light.svg" width="820" alt="Bar charts of seconds to disassemble four large files. kestro is faster than objdump and llvm-objdump on each.">
</picture>

Static Linux build, output discarded, same machine for every tool. kestro keeps the whole file and a map of its code in memory: 1086 MB at peak on the largest file, against 372 MB for objdump.

<details>
<summary>Time and peak memory for every tool</summary>

| File | kestro | kestro --json | objdump -d | llvm-objdump -d |
|---|---|---|---|---|
| shell32.dll, Windows 11, 6.2 MB of code | 0.56 s, 46 MB | 0.58 s, 57 MB | 1.19 s, 14 MB | 0.87 s, 44 MB |
| libclang-cpp.so, 88 MB | 4.76 s, 282 MB | 4.95 s, 287 MB | 9.36 s, 94 MB | 6.61 s, 129 MB |
| libxul.so, 196 MB | 12.53 s, 633 MB | 12.76 s, 634 MB | 23.10 s, 144 MB | 15.61 s, 171 MB |
| libQt6WebEngineCore.so, 343 MB | 19.18 s, 1086 MB | 19.68 s, 1087 MB | 36.43 s, 372 MB | 25.87 s, 443 MB |

</details>

### Hostile code

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/desync-dark.svg">
  <img src="assets/desync-light.svg" width="820" alt="Bar charts of real instructions missed and bogus instructions listed on desync-cc. kestro misses 2 and lists 451 bogus ones; objdump misses 389 and lists 752.">
</picture>

desync-cc hides junk bytes behind opaque predicates and records which instructions really run. ddisasm lists fewer bogus instructions on it but misses 3,835 real ones.

| Set | kestro | objdump | llvm-objdump | rizin | ddisasm 1.9.5 |
|---|---|---|---|---|---|
| Polaris dirty bytes, 13,769 bytes: instruction starts decoded inside them | 52 | 4,715 | 4,506 | 38 | 396 |
| GuLoader stage 1 shellcode, 128 traced instructions: missed | 0 | 36 | | | |

### Clean code

Stripped binaries scored against compiler ground truth, padding left out for every tool.

| Set | Tool | Instruction precision | Instruction recall |
|---|---|---|---|
| x86-sok, all 328 ELF binaries (gcc, clang, x86 and x64, O0 to Ofast) | kestro | 0.9997 | 0.9999 |
| | objdump 2.46 | 0.9887 | 1.0000 |
| | llvm-objdump 21 | 0.9841 | 1.0000 |
| x86-sok, 14 of those | kestro | 0.9999 | 0.9998 |
| | rizin 0.8.2 | 0.9995 | 0.7717 |

| Set | Function-start recall (kestro) | Precision (kestro) | Recall (rizin) | Precision (rizin) |
|---|---|---|---|---|
| x86-sok, 328 ELF | 0.994 | 0.984 | 0.715 (14 files) | 0.997 |
| Assemblage x64, 80 PE with PDB | 0.911 | 0.753 | 0.408 | 0.599 |
| Assemblage x86, 80 PE with PDB | 0.924 | 0.661 | 0.652 | 0.783 |
| Windows 11 x64 system files, 8 | 0.971 | 0.995 | 0.581 | 0.999 |
| Windows 11 x86 system files, 4 | 0.891 | 0.885 | 0.730 | 0.965 |

### Fuzzing

The release binaries have taken 137,000 mutated PE, ELF and raw inputs, and the last 36,000 found nothing.

## Supports

- PE and ELF executables and libraries, and raw code
- x86 and x64
- C++ names from GCC, Clang and MSVC and Rust names, demangled
- Runs on Linux and Windows
- No ARM or debug information

## License

[MIT](LICENSE)
