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
cargo build --release --target x86_64-unknown-linux-musl
```

Use `--target x86_64-pc-windows-gnu` with mingw-w64 installed for the Windows `.exe`.

## Use

```
kestro app.exe                  whole listing, Intel syntax
kestro app.exe main             one function by name
kestro libfoo.so 0x4a10         the function containing an address
kestro app.exe CreateFileW      every instruction that uses an import
kestro --list app.exe           one line per function
kestro --info sample.exe        what the file is and what the loader maps
kestro -b --raw 32 --base 0x401000 shellcode.bin
kestro --json app.exe | jq '.lines[] | select(.kind == "junk")'
```

Common objdump flags work too, combined ones like `-drw` included. Output is colored and paged on a terminal, and plain text when piped or with `NO_COLOR` set.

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

sections          address                   memory   file offset   file size  perms  entropy  note
  .text           0x140001000               0x7b40         0x400      0x7c00  r-x       6.29
  .rdata          0x14000a000                0xea0        0x8200      0x1000  r--       4.15
  ...

anomalies         none
```

It also covers imports, exports, overlay, signature, build tool and timestamp, and recognises .NET, Go and Rust binaries.

## Measured

### Speed

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/speed-dark.svg">
  <img src="assets/speed-light.svg" width="820" alt="Bar charts of seconds to disassemble four large files. kestro takes under a third of objdump's time on each.">
</picture>

Static Linux build, output discarded, same machine for every tool. The speed costs memory: 941 MB at peak on the largest file, against 372 MB for objdump.

<details>
<summary>Time and peak memory for every tool</summary>

| File | kestro | kestro --json | objdump -d | llvm-objdump -d |
|---|---|---|---|---|
| shell32.dll, Windows 11, 6.2 MB of code | 0.39 s, 34 MB | 0.45 s, 43 MB | 1.27 s, 14 MB | 1.09 s, 44 MB |
| libclang-cpp.so, 88 MB | 2.64 s, 249 MB | 3.06 s, 258 MB | 9.88 s, 94 MB | 8.17 s, 128 MB |
| libxul.so, 196 MB | 6.83 s, 553 MB | 7.58 s, 563 MB | 23.86 s, 144 MB | 19.51 s, 169 MB |
| libQt6WebEngineCore.so, 343 MB | 10.34 s, 941 MB | 11.17 s, 947 MB | 36.81 s, 372 MB | 31.07 s, 441 MB |

</details>

### Hostile code

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/desync-dark.svg">
  <img src="assets/desync-light.svg" width="820" alt="Bar charts of real instructions missed and bogus instructions listed on desync-cc. kestro misses 2 and lists 526 bogus ones; objdump misses 389 and lists 752.">
</picture>

desync-cc hides junk bytes behind opaque predicates and records which instructions really run. ddisasm lists fewer bogus instructions on it but misses 3,835 real ones.

| Set | kestro | objdump | llvm-objdump | rizin | ddisasm 1.9.5 |
|---|---|---|---|---|---|
| Polaris dirty bytes, 13,769 bytes: instruction starts decoded inside them | 578 | 4,715 | 4,506 | 38 | 396 |
| GuLoader stage 1 shellcode, 128 traced instructions: missed | 0 | 36 | | | |

### Clean code

Stripped binaries scored against compiler ground truth, padding left out for every tool.

| Set | Tool | Instruction precision | Instruction recall |
|---|---|---|---|
| x86-sok, 82 ELF binaries (gcc, clang, x86 and x64, O0 to Ofast) | kestro | 0.9997 | 0.9999 |
| | objdump 2.46 | 0.9887 | 1.0000 |
| | llvm-objdump 21 | 0.9844 | 1.0000 |
| x86-sok, 14 of those | kestro | 0.9999 | 0.9996 |
| | rizin 0.8.2 | 0.9995 | 0.7717 |

| Set | Function-start recall (kestro) | Precision (kestro) | Recall (rizin) | Precision (rizin) |
|---|---|---|---|---|
| x86-sok, 82 ELF | 0.986 | 0.874 | 0.715 (14 files) | 0.997 |
| Assemblage x64, 80 PE with PDB | 0.904 | 0.754 | 0.408 | 0.599 |
| Assemblage x86, 80 PE with PDB | 0.908 | 0.656 | 0.652 | 0.783 |
| Windows 11 x64 system files, 8 | 0.968 | 0.996 | 0.581 | 0.999 |
| Windows 11 x86 system files, 4 | 0.851 | 0.888 | 0.730 | 0.965 |

### Fuzzing

The release binaries have taken 137,000 mutated PE, ELF and raw inputs, and the last 36,000 found nothing.

## Supports

- PE and ELF executables and libraries, and raw code
- x86 and x64
- Runs on Linux and Windows
- No ARM, Mach-O, relocatable object files, demangling or debug information

## License

[MIT](LICENSE)
