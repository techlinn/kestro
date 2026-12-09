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

Download the Linux or Windows zip from the [latest release](../../releases/latest). The Linux binary is static and runs on any x86-64 Linux. Its zip also holds completions for bash (`kestro.bash`), zsh (`_kestro`) and fish (`kestro.fish`) and the manual page `kestro.1`; `kestro --completions <shell>` and `kestro --man` print the same files.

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

Common disassembler flags work too, combined ones like `-drw` included. Output is colored and paged on a terminal, and plain text when piped or with `NO_COLOR` set.

For tools that read the GNU binutils layout, such as perf annotate and Compiler Explorer, pass `--gnu-format`. To drop kestro in where a tool calls a disassembler by name, put a two-line script under that name early in your `PATH`, `#!/bin/sh` followed by `exec kestro --gnu-format "$@"`. On a normal build the output matches the GNU layout byte for byte; where the code hides instructions it shows the instructions kestro found, with junk as `.byte`.

When a call goes to one of about 9,500 Windows API or C library functions, the instructions that set its arguments in the same block get the parameter name as a comment, such as `push 3  ; dwCreationDisposition` or `lea rdi, [0x2017]  ; s "usage"`. The names come from the MinGW-w64 and glibc headers. The scan stops at the start of the block and at an earlier call, so an argument set on another path stays unnamed. In JSON the same name is the `argument` field of the code line.

<details>
<summary>Every option</summary>

| Option | What it does |
|---|---|
| `-b`, `--bytes` | show the raw bytes of each instruction |
| `--att` | AT&T syntax (default is Intel) |
| `--list` | one line per function: address, size, kind, where the name came from, section and name |
| `--info` | summarise the file, what the loader really maps and where the headers and the loader disagree |
| `--strings` | list the strings the code uses, each with the functions that use it |
| `--graph` | print a function's blocks and edges as Graphviz DOT, or as JSON with --json |
| `--xrefs` | list every call, jump, branch, read and pointer that reaches a function, import, label or address, with the function it sits in and its instruction |
| `--xrefs-from` | list what a function calls, reads and points at, and the jumps that leave it |
| `--depth <n>` | with --xrefs, also list the callers of each caller, n levels deep, indented |
| `--check` | print the anomalies and the anti-disassembly findings --info lists, and exit 2 when there are any, 0 when there are none |
| `--json` | write JSON |
| `--jsonl` | write JSON Lines: a header object, then one object per listing line or function, streamed |
| `--raw <32\|64>` | treat the file as raw code of that bitness (--target=binary with -m i386 or -m i386:x86-64 also works; -b stays the short form of --bytes) |
| `--scan <pattern>` | find a pattern in the code sections of the file and print address, RVA and file offset of each hit |
| `--mask <mask>` | the x and ? mask of a C string or byte array pattern |
| `--classes` | print each byte of a function's instructions with its class: opcode, register field, branch, address, and the masked bytes a pattern would use |
| `--make-pattern` | print the shortest pattern that matches only the given function's code in the file |
| `--diff` | compare two builds: list the functions that changed, were renamed, removed or added, matched by name and then by code with addresses masked |
| `--reference-pattern` | a pattern over code that calls or addresses the function, with the numbers that resolve the target |
| `--against <file>` | with --make-pattern, test the pattern on another build; give it again for more builds |
| `--corpus <dir>` | with --scan or --make-pattern, scan every file under the folder with 4 workers and list the files that match; --scan then needs no file of its own (run kestro under nice for low priority) |
| `--targets <file>` | with --make-pattern, make a pattern for every name or address in the file, one per line, as CSV or JSON |
| `--scan-list <file>` | scan for every pattern in the file, one name and pattern per line, as CSV or JSON |
| `--format <rust\|c>` | with --pattern or --make-pattern, print only the pattern as code with a find function |
| `--profile <strict\|normal\|loose>` | which bytes --classes and --make-pattern mask (default normal) |
| `--pattern <text> [mask]` | read a byte pattern (IDA, x64dbg, nibble, C string or byte array with mask) and print it in every form |
| `--base <addr>` | load address of a raw file (default 0) |
| `--hex <bytes>` | decode these bytes in place of a file, as 64-bit code unless --raw 32 is given, in any form --pattern reads |
| `--start-address <addr>`, `--stop-address <addr>` | list only the code from one address up to another |
| `-j`, `--section <name>` | list only one section |
| `-S`, `--source` | show the source line of each run of instructions from the DWARF line table, mark inlined calls and print a repeated line once; -l, --line-numbers shows only file and line, and with --json each code line gets source_file and source_line |
| `--prefix <dir>`, `--prefix-strip <n>` | look for source files under another folder: drop the first n folders of each absolute path, then put dir in front |
| `--debug-file-directory <dir>` | also look here for separate debug files by build ID and debug link (/usr/lib/debug is always searched) |
| `--amd` | decode as an AMD CPU does (default is Intel) |
| `--no-pager` | never page the output |
| `--visualize-jumps[=STYLE]` | draw the jumps inside each function as arrows in a fixed gutter before the instruction, loops in their own line style; STYLE is color, unicode or off (extended-color works too) |
| `--gnu-format` | write the listing in the GNU binutils layout, byte for byte where it can, for perf annotate, Compiler Explorer and scripts; AT&T syntax and raw bytes by default, and -v prints the version |
| `--color[=WHEN]` | colour the listing: always, auto or never (default auto, which honours NO_COLOR, CLICOLOR_FORCE and CLICOLOR=0); --color alone means always |
| `-h`, `--help` | show this help |
| `-V`, `--version` | show the version |
| `-v`, `--verbose` | with --version, also the commit and the target |
| `--completions <bash\|zsh\|fish>` | print a completion script for the shell |
| `--man` | print this help as a manual page |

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

sections          address                   memory   file offset   file size  perms  entropy  note
  .text           0x140001000               0x7b40         0x400      0x7c00  r-x       6.29
  .rdata          0x14000a000                0xea0        0x8200      0x1000  r--       4.15
  ...

anomalies         none
```

It also covers imports, exports, overlay, signature, build tool and timestamp, recognises .NET, Go and Rust binaries, and says how far the emulator got through the startup code and why it stopped.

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

- PE, ELF and Mach-O executables and libraries, ELF and COFF object files, and raw code
- x86 and x64; for a fat Mach-O file, its x86-64 slice
- C++ names from GCC, Clang and MSVC and Rust names, demangled
- Runs on Linux and Windows
- No ARM or debug information

## License

[MIT](LICENSE)
