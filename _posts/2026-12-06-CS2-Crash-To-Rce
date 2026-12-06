---
title: From a CS2 Client Crash to Remote Code Execution
date: 2026-12-06 00:00:00 +0100
categories: [research]
tags: [research, cs2, reverse-engineering, rce]
toc: true
---

# Part 1 - A weird compiled model

This started with a compiled Counter-Strike 2 model and its vertex data. I was looking at the MBUF/VBIB part of the resource, which tells the client how to turn encoded bytes into vertices. The model is game content, but the client still has to parse it, allocate memory, and decode it before it can render anything.

My first malformed model crashed CS2. That got my attention, but a crash on its own doesn't tell you much. I wanted to know **which bytes were being written, where they landed, and whether the game ever used them for anything important**.

The first bug I chased involved a huge vertex count. The game used a 32-bit count-times-stride calculation when sizing an allocation, but passed the original count into the decoder. In the cases I tested, that meant a relatively small allocation and a decoder that could write beyond it. I could see the changed bytes in the client, so this wasn't just a suspicious calculation in a disassembler.

At this point I thought I might be close to code execution. I wasn't.

## 1.1. Why that first bug looked promising

The raw MBUF parser in the tested `meshsystem.dll` reaches its allocation calculation near module offset `+0x46940`. One of my early models used a vertex count of `0x4000000B` and stride 20. The real multiplication is `21,474,836,700`, but its low 32 bits are only **220**. In an observed run, the parser requested 304 bytes after adding the aligned index portion, and the allocator reported 320 usable bytes. The decoder still received the original huge count.

That mismatch explains how encoded vertex data could change memory beyond the allocation. It is a real heap-corruption route, but the later Calculator demonstration came from a separate version-1 stack-copy path. Keeping those two paths separate turned out to be important; otherwise a dramatic heap crash could easily be mistaken for evidence of the final execution chain.

# Part 2 - So many crashes

I tried to follow the heap corruption into something useful. One file changed an allocator-list link to zero. I watched the allocator read that value and continue, and separate normal client runs even made it into the game and exited cleanly. That was interesting, but zero was just a list terminator in that path. It didn't give me a chosen live pointer.

Other files affected a normal-conversion loop. I saw writes beyond an allocation, changed descriptor values, and renderer requests that were *way* larger than the memory actually available. Some runs crashed while reading outside a vertex or index buffer. A few ran farther than I expected. The outcome also changed with heap placement, even when I used the same file.

I kept running into the same problem: I could make CS2 crash, and I could explain several of those crashes, but I still couldn't point to an instruction that used my bytes as a call target. A large out-of-bounds read isn't automatically RCE. Neither is a pointer-shaped value in a crash dump.

Here is the short version of those dead ends:

| What I tested | What I actually observed | Why I kept looking |
| --- | --- | --- |
| A file-selected zero in an allocator link | A native allocator read consumed the zero and the client could continue. | Zero ended that list walk; it was not a chosen live node address. |
| `NORMAL0` conversion beyond the allocation | File-influenced converted values reached out-of-bounds stores. At stride 24, one boundary store was at `dest+304`, and the renderer later read a changed value as data. | The observed read was not an indirect call or another control-flow use. |
| Descriptor and renderer-size changes | The client made oversized buffer requests and, in some runs, faulted while reading far beyond the original source. | Those requests and crashes established memory-safety impact, but no chosen instruction pointer. |

I also learned to separate *a debugger-observed healthy window* from an ordinary run. For the important cases, I kept the exact input file, a control file, the binary identity, the debugger trace, and at least one run without a debugger. If the same model moved a heap object on another launch, I recorded that instead of treating the first layout as a rule.

So I went back to the decoder itself.

# Part 3 - The one-byte difference

The breakthrough came from a different path in the version-1 vertex decoder. This one didn't need a ridiculous vertex count. The model used an ordinary count of 256 vertices and an effective stride of 384 bytes.

The decoder checked whether the stream had enough **input** bytes. For this stride, it wanted 480 bytes after a one-byte header. A control model declaring 480 bytes in total failed that check. A matching model declaring 481 bytes passed it. That one-byte difference made the decoder take a copy path it otherwise skipped.

Once it passed, the decoder copied 384 bytes from the model into its stack frame. The destination did not safely contain that entire copy. The bytes reached a saved return address and, more importantly for this demonstration, a callback pointer that the decoder used while processing the first vertex block.

I first put a recognizable marker where the callback would land. In the debugger, I saw the callback slot change to my marker. The client then attempted the indirect call through that exact value. It crashed, of course—the marker wasn't executable—but this was the result I had been looking for. The model wasn't only damaging memory; it was selecting a control-flow target that the client actually invoked.

## 3.1. The exact resource change

The enlarged compiled model is 4,042 bytes. Its MBUF block starts at file offset 816 and is 869 bytes long. The vertex-stream header is at MBUF `+0x158`, or file offset 1160; the copied tail starts immediately after that header. I moved the separate index stream to MBUF `+0x340` so the longer vertex stream stayed inside the MBUF block.

The model declares 256 vertices and encodes stride `0x80000180`; the decoder uses an effective stride of `0x180` (384). The matched control and candidate differ at **one byte in the compiled model**, file offset 852 (`MBUF+0x24`). That byte changes the declared vertex-stream length from `0x1E0` (480) to `0x1E1` (481). The control reached an active game and exited normally. The candidate reached the stack copy and, in a full-client debugger run, the changed callback call.

Here is the relevant logic in simplified pseudocode. This is a description of the tested path, not a claim that these are the game's original C++ lines:

```cpp
required_tail = stride + (stride >> 2);  // 384 + 96 = 480
if (bytes_after_version_header < required_tail)
    return -2;

copy(stack_destination, source_end - required_tail, stride);  // 384 bytes
```

The check answers “can I read this many bytes from the file?” It never answers “can my stack destination hold the following copy?” That is the actual mismatch.

## 3.2. Where the 384 bytes land

The decoder begins near `meshsystem.dll+0x12ED80`. Its prologue saves seven registers and reserves `0x150` bytes of stack space. Let `S` be `RSP` after that prologue. In an isolated native test, the debugger recorded destination `S+0x50`, source pointing into the 480-byte post-header input tail, and length `0x180`. A separate full-client trace tied the same copy path to the packaged model.

These are the two exact instructions I used as anchors in the debugger. The module offsets matter here; a nearby public symbol name shown by the debugger was not a reliable name for the decoder.

```asm
meshsystem.dll+0x12EE55: call meshsystem.dll+0x132E80
meshsystem.dll+0x12EEE1: call qword ptr [rsp+0x1A8]
```

The copy covers `S+0x50` through `S+0x1CF` inclusive. Two important qwords sit inside that span:

| Value in the decoder frame | Stack address | Offset from copied-tail start |
| --- | ---: | ---: |
| Saved return address | `S+0x188` | `0x138` |
| Block-helper callback | `S+0x1A8` | `0x158` |

```text
S+0x50   copied-tail +0x000   first chain qword
          ...
S+0x188  copied-tail +0x138   saved return address
S+0x1A8  copied-tail +0x158   callback pointer
S+0x1CF  copied-tail +0x17F   final byte of the copy
```

The callback originally pointed to a helper at `meshsystem.dll+0x12E4C0`. In one isolated native test I replaced its eight bytes with `0x0000000041424344`. The debugger saw the callback qword change to that value, then recorded the indirect call and a fault with `RIP` equal to the marker. A separate isolated test put `RIPMARK!` over the saved return address and caught the decoder's `ret` using those exact bytes.

The stronger client check used the packaged model itself. Its callback marker became `0x0000000042424242` in the live CS2 process, and the same indirect call attempted to execute that value. The tail copy happens before the vertex-block loop, even for a zero count. With this model's count of 256, the first block size is `min(256, (8192 / 384) & ~15) = 16` vertices, so the callback is reached before the function could return through its overwritten saved return address. That is why the callback became the useful control point.

# Part 4 - From the callback to a process launch

The next step was to replace the marker with a useful target. I used a short stack-pivot instruction in a DLL already loaded by the game. When the decoder called through the overwritten pointer, that instruction moved execution into the other bytes copied from the model.

Those bytes formed a small return-oriented chain. It reused code already in the process, prepared a command string, found Windows' `WinExec` function at runtime, and entered it. The first benign local proof launched Notepad. I kept both debugger evidence of the path into `WinExec` and ordinary client process records tying the new process to CS2.

For the final report demonstration I changed the command to Calculator. The point of both commands was the same: show a new process started because CS2 decoded the model. The client crashed afterward. The chain did not include a safe path back to gameplay.

There is an important address detail here. The chain resolves `WinExec` dynamically, so it does not need to guess where `kernel32.dll` loaded. It **does** assume a particular load address for the bundled DLL used by the pivot and the rest of the chain. There is no information leak in this PoC. I can call it leak-free in the tested layout; I cannot call it independent of ASLR or claim that the same bytes will work on every Windows installation.

## 4.1. Why this pivot reaches the copied bytes

The current Calculator tail places `0x80015FEB` at copied-tail offset `0x158`, the callback qword. In the measured layout this is `dbghelp.dll+0x25FEB`, an `add rsp, 58h; ret` sequence. The builder assumes `dbghelp.dll` starts at `0x7FFF0000`, so `0x7FFF0000 + 0x25FEB = 0x80015FEB`.

The stack arithmetic is the neat part. Just before the callback, the decoder's stack pointer is `S`. The indirect `call` pushes its return address at `S-8`. The pivot adds `0x58`, taking `RSP` to `S+0x50`—exactly the start of the 384 bytes copied from the file. Its `ret` consumes the first eight-byte value there as the next instruction pointer.

```asm
meshsystem.dll+0x12EEE1: call qword ptr [rsp+1A8h]
dbghelp.dll+0x25FEB:     add rsp,58h
dbghelp.dll+0x25FEF:     ret
                           ; next address comes from the copied tail at S+0x50
```

The earlier marker test proved this pivot separately: after the call entered the gadget, the next `RIP` became the marker placed in the tail's first qword. I only added the longer chain after that short test worked.

## 4.2. What the Calculator chain contains

The execute tail is 384 bytes long. Its first 37 eight-byte slots—296 bytes—hold the chain entries and data. The overwritten saved return is later at tail offset `0x138` (312 bytes), and the callback target is at `0x158` (344 bytes). The useful chain therefore starts at the stack-pivot landing point and fits before either control slot.

| Tail slots | Purpose |
| --- | --- |
| 0–4 | Write the null-terminated API name `WinExec` into writable `dbghelp.dll` memory. |
| 5–9 | Write the null-terminated command `calc` into nearby writable memory. |
| 10–16 | Set up the DLL's existing helper for obtaining `kernel32.dll` and its result table. |
| 17–24 | Resolve the address of `WinExec`; the helper skips five reserved stack slots. |
| 25–28 | Set `RCX` to the address of the `calc` string. |
| 29–36 | Set `RDX` to zero, load the resolved function pointer, and finish with `jmp rax`. |

In this exact chain, the `calc\0` bytes are one eight-byte slot. That is a choice in the demonstration's layout, **not** a measured maximum command length imposed by the VBIB bug. The decoder's file-controlled copy spans 384 consecutive bytes; using more of that space for a different chain would require changing the layout and testing it.

The command choice is explicit in the helper that builds the tail:

```python
put("calc_command", int.from_bytes(b"calc\0", "little"))
```

For readers checking the binary, the string destinations in the measured layout are `0x80150000` for `calc` and `0x80150008` for `WinExec`. The resolved `WinExec` pointer is read back from `0x80156B30`. Some short register-loading gadgets have memory side effects, so the chain also parks them on writable scratch addresses instead of letting them touch an invalid pointer. The last transfer is a **jump** into the resolved API, not a direct hard-coded `kernel32.dll` call.

The full-client instruction trace that followed the pivot, resolver, final `jmp rax`, and first instruction of `WinExec` was made with the earlier **Notepad** command. Two additional client runs without a debugger recorded a Notepad child whose parent PID was the exact CS2 process. The Calculator builder uses the same chain shape with `calc\0` in the command slot, and its generated model and packaged map were checked byte-for-byte. The Calculator process result in this story is my client-side observation, not a separate Calculator debugger trace.

## 4.3. The ASLR boundary

The bundled `dbghelp.dll` was measured at `0x7FFF0000` in the retained local client traces. The DLL also has relocations and `DYNAMIC_BASE` enabled. Those observations were made on one machine during one boot, and I did not record the module base on the separate laptop. Reusing that base in the payload made the chain work in the tested layout; it does not prove that Windows will use the same base after every reboot or on every host.

This is why I describe the PoC as **leak-free but fixed-address**. It avoids a fixed `kernel32.dll` address by resolving `WinExec`, while the bundled-DLL gadgets and writable-data addresses still depend on the assumed `dbghelp.dll` base.

# Part 5 - Testing the normal join flow

Local tests showed that the file could reach the client decoder and launch a process. I still wanted to know what happened when a player joined a server in the usual way, without manually putting the files on that player's PC.

I used a controlled, password-protected CS2 server and a non-public test item. The server selected the content; CS2 presented the joining player with its normal Download/Join prompt, and Steam handled the download. This distinction matters: the server chose what the client should load, while the client acquired the files through the game's usual content flow.

I tested from a separate Windows laptop and Steam account with a fresh map cache. After I accepted the prompt, a new `notepad.exe` appeared in Task Manager and CS2 crashed. Seeing a process appear on another machine was the moment this stopped feeling like a debugger-only trick.

I later used the Calculator version for the report reproduction. That run showed a new `calc.exe` followed by a CS2 crash. The Calculator package was checked against the generated files. For the Notepad laptop test, I saw the new process in Task Manager; I did not capture a debugger trace or DLL load-address measurement there. The Calculator outcome is my later Windows-client observation, without a Calculator-specific debugger trace.

## 5.1. What was actually packaged

The builder starts from the enlarged compiled resource, places the execute tail in the model, and rebuilds the map VPK so that its embedded copy of the model matches the loose copy. It produces three add-on inputs:

```text
addoninfo.txt
maps/diagmap3.vpk
models/ui/vbibdeco.vmdl_c
```

Workshop Manager packages those inputs for the test item. On the server I used `host_workshop_map` with the item's ID, then checked more than the displayed map name. The same map name can belong to an older item, so I checked that Steam's genuine installed-item cache and manifest contained the selected item and that the server had spawned `diagmap3`. Only after that did I treat the server as ready for a fresh client join.

The current builder is tied to my test machine: it imports helper modules and reads a base resource through local paths. The three generated add-on files are the direct reproduction input. Anyone rebuilding from source on a different PC also needs those helper modules and the base resource, with the paths adapted to their installation.

The joining client saw the game's Download/Join prompt and accepted it. That is the user interaction in this route. The server selected the content; Steam supplied the download. The player did not manually copy the model or run a separate executable.

## 5.2. What each result proves

I kept the evidence separated because several stages can look similar from the outside:

| Test | Recorded result | Limit |
| --- | --- | --- |
| Matched 480-byte control | The client reached active game status and exited normally. | It does not enter the 384-byte tail-copy path. |
| 481-byte marker candidate in the client | The debugger saw the file value replace the callback and the indirect call use it. | The marker deliberately faults; it is a control-flow proof, not a process launch. |
| Notepad execute package in ordinary local clients | Two no-debugger runs recorded a new Notepad process with the exact CS2 PID as its parent. | These were local client runs with the resource already staged. |
| Notepad execute package under a read-only debugger | The trace followed the callback, stack pivot, resolver, final jump, and entry into `WinExec`, with a matching child process. | This trace is for Notepad, not for the later Calculator command. |
| Controlled server and separate laptop | The server's Steam cache and active map were checked. After Download/Join, I saw a new Notepad process in Task Manager and then a CS2 crash on the laptop. | I did not collect laptop-side VPK hashes, parent PID, DLL base, or a debugger trace. |
| Calculator variant | The builder output and packaged model contain `calc`; the report reproduction showed a new Calculator process followed by a crash. | There is no retained Calculator-specific debugger trace in this draft. |

That table is not meant to make the result sound weaker. It is the reason I can explain exactly where file bytes become a call target without claiming a trace I never captured.

# Part 6 - Writing the report

The report I am preparing for Valve focuses on the actual bug: a source-length check followed by a stack copy that reaches control data. It includes the affected build, the relevant DLLs, the decoder location, the callback call, the Calculator demonstration, and a suggested destination-capacity check.

## 6.1. Build identity

The offsets in this post are module-relative offsets for the tested Windows client. Different game builds can move instructions, so I pinned the binary identity instead of treating those offsets as universal:

| Field | Tested value |
| --- | --- |
| Steam app | `730` |
| Steam build ID | `27045800` |
| Patch version | `1.42.0.1` |
| Client version | `2000951` |
| Source revision | `11288028` |
| `steam.inf` version date/time | `Nov 30 2026`, `15:35:46` (timezone not recorded) |
| `meshsystem.dll` SHA-256 | `512CDD932F90E9B629821F32A4BA5E41D02E6A709F238E7E2E0E112B0DFD8E3D` |
| Bundled `dbghelp.dll` SHA-256 | `13F0C74845318B52B76E6000564B1A99C37DE48422B44AC74D034FA222C65A23` |

## 6.2. What I would fix

The source-length check should stay, but the decoder also needs to compare `stride` with the **actual remaining capacity of the destination at `RSP+0x50`** before the copy. If a 384-byte tail is a legitimate input, the destination needs to be large enough for it; otherwise the decoder should reject that stream. The arithmetic should be checked without integer overflow, and a regression test should cover the matched 480/481-byte pair and verify that neither the callback nor the saved return address changes.

This file remains an **unpublished draft** while I prepare the private report. It now contains precise offsets and an exploit-chain explanation, so `published: false` should remain in the front matter until disclosure is coordinated. A disclosure timeline, patch status, and any CVE can be added when they are confirmed; I am not assuming any of those exist yet.

# Final Thoughts

The hardest part wasn't making CS2 crash. It was refusing to call every crash a win.

The early heap bug produced a lot of noise: allocator state, normal-conversion writes, huge renderer requests, and different fault sites on different runs. The useful result came from slowing down and asking a smaller question: **what does the decoder copy, and what is sitting immediately after that stack destination?**

One byte changed whether that copy happened. From there, the callback trace gave me a concrete path from model bytes to execution control, and the process launch gave me an outcome I could actually show.

Watching Calculator appear was pretty surreal. Now the important part is giving Valve enough detail to reproduce and fix the copy safely. :D
