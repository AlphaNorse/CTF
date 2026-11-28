[README.md](https://github.com/user-attachments/files/35535148/README.md)
# edgesync CTF — Reverse-Engineering Writeup (Ghidra + Linux Tools)

Nov 27, 2026 · @AlphaNorse

## Challenge overview

The `edgesync` implant is a 14 KB stripped Linux HTTP service that withholds a secret until a caller proves it is the legitimate controller; reversing the key schedule recovers that secret, **`FLAG{64dd597013eb5623e6439c55d9c61cb9}`**, without ever guessing the token.

*'**Responders pulled the binary off a compromised workstation where it ran as a background service named `edgesync`, disguised as routine housekeeping. A copy was preserved and the live service republished to the analyst host at `http://IP:8080`. The service answers three HTTP routes; one of them, `POST /beacon`, returns only a bland acknowledgement unless the request carries the correct `"token"`. The task is to make the implant "give up its secret": determine the protected value it releases to its real controller.'*

The whole secret is baked into the binary and derived deterministically, so the fastest path is pure static reverse engineering: read the key-derivation routine, reimplement it, and decode the embedded ciphertext offline. A running copy is then only needed to confirm the answer. The sections below walk through that process with [Ghidra](https://ghidra-sre.org/) for decompilation and standard Linux tools for triage, and links to reference documentation for each of the techniques.

> Scope note: everything here is done against a preserved sample inside a sealed lab. Treat the binary as live malware — see the next section.

## Setting up a safe analysis environment

Treat the sample as live malware: build a two-VM lab on an isolated host-only network — a Linux victim VM that runs the edgesync service and a Linux gateway VM that stands in for the internet, so the implant's attempts to reach its controller are intercepted and recorded rather than leaving the lab ([SANS: designing a malware analysis lab](https://www.sans.org/blog/designing-a-malware-analysis-lab-with-remnux)).

A practical setup:

- **Victim host (Linux).** A throwaway Linux VM (VirtualBox/KVM) runs `edgesync`. Give it a single host-only adapter, no NAT or bridged interface, and point its default route and DNS at the gateway VM. Snapshot before detonation so you can roll back.
- **Gateway host (Linux).** A second Linux VM on the same host-only network acts as the fake internet. [REMnux](https://remnux.org/) is the ready-made toolkit for this; it ships the services a sample expects to call.
- **Intercept DNS and web on the gateway.** Run [INetSim](https://www.inetsim.org/) — or `fakedns` plus an HTTP listener — so the implant's controller lookups resolve to the gateway and its HTTP beacon lands on a service you control, then record everything with `tcpdump`/Wireshark ([REMnux network-simulation tools](https://docs.remnux.org/discover-the-tools/explore+network+interactions/services)).
- **Handle the file inert first.** Keep the sample non-executable while you triage it statically (`chmod -x`, or analyse a copy). Static analysis never runs the code, so it is always the safe first pass ([Ghidra: installation and setup](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md)).
- **Only detonate deliberately.** Run `edgesync` last, with its route pointed at the gateway so you can watch it beacon, never on a routable interface.

Tool inventory used below:

| Tool | Role | Reference |
| --- | --- | --- |
| `file`, `readelf`, `nm` | ELF triage and metadata | [binutils manual](https://sourceware.org/binutils/docs/) |
| `strings` | pull printable text / endpoint hints | [`strings(1)`](https://man7.org/linux/man-pages/man1/strings.1.html) |
| `checksec` | report binary hardening | [pwntools `checksec`](https://docs.pwntools.com/en/stable/commandline.html) |
| `objdump` | quick disassembly | [`objdump(1)`](https://man7.org/linux/man-pages/man1/objdump.1.html) |
| Ghidra | decompilation and analysis | [Ghidra](https://ghidra-sre.org/) |
| `python3` | reimplement the key schedule | [Python docs](https://docs.python.org/3/) |
| `curl` | craft the confirming beacon | [`curl`](https://curl.se/docs/manpage.html) |

## Step 1 — Static triage with Linux tools

Before opening a decompiler, cheap command-line triage tells you what you are dealing with: a stripped, dynamically-linked 64-bit ELF that implements a tiny HTTP server.

**Identify the file.** `file` reads the ELF header and reports architecture, linkage, and whether symbols were stripped ([`file(1)`](https://man7.org/linux/man-pages/man1/file.1.html)).

```
$ file edgesync
edgesync: ELF 64-bit LSB executable, x86-64, ... dynamically linked,
  interpreter /lib64/ld-linux-x86-64.so.2, ... stripped
```

`stripped` means there are no function names to lean on — Ghidra will label everything `FUN_<addr>`, so you navigate by strings and cross-references instead ([Ghidra docs: stripped binaries](https://github.com/NationalSecurityAgency/ghidra/tree/master/GhidraDocs)).

**Check hardening.** `checksec` shows mitigations, which hint at how the code was built ([pwntools checksec](https://docs.pwntools.com/en/stable/commandline.html)). This binary is a non-PIE executable (ET\_EXEC) with NX, stack canaries (note the `__stack_chk_fail` import) and partial RELRO — FORTIFY-enabled (the \_chk wrappers) but otherwise ordinary. Because it is non-PIE, it loads at a fixed base (0x400000), which is why every address in the disassembly is absolute, e.g. 0x401xxx, rather than relative.

**Pull the strings.** `strings` is the single most productive first look; the printable text exposes the whole protocol surface ([`strings(1)`](https://man7.org/linux/man-pages/man1/strings.1.html)).

```
$ strings -n 5 edgesync
...
content-length:
GET /healthz
GET /status
POST /beacon
"token"
0.0.0.0
--listen
HTTP/1.1 200 OK
{"service":"edgesync","state":"idle"}
{"status":"beacon acknowledged"}
HTTP/1.1 202 Accepted
...
```

That output alone frames the challenge: three routes (`/healthz`, `/status`, `/beacon`), a `"token"` field consumed by `/beacon`, a `--listen host:port` CLI option, and two distinct `/beacon` responses (a `202 Accepted` acknowledgement vs. a `200 OK`). The `200 OK` branch is the one worth chasing — it is what a *successful* beacon returns.

**List imports.** The dynamic symbol table shows which libc functions the code calls, which predicts its behaviour before you read a single instruction ([`nm(1)`](https://man7.org/linux/man-pages/man1/nm.1.html), [`readelf(1)`](https://man7.org/linux/man-pages/man1/readelf.1.html)).

```
$ nm -D edgesync
   socket, bind, listen, accept, setsockopt   # BSD sockets server
   strstr, strchr, strncasecmp, strtol        # hand-rolled HTTP parsing
   malloc, dprintf                            # builds + writes the response
   inet_pton                                  # parses the --listen address
```

No crypto library is imported, so any "encryption" is hand-rolled arithmetic in the binary — exactly the kind of thing to reimplement by hand.

## Step 2 — Loading and analysing in Ghidra

Ghidra turns the stripped machine code into readable C-like pseudocode, which is where the real work happens ([Ghidra project, NSA](https://ghidra-sre.org/), [Getting Started guide](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md)).

1. **Create a project and import.** Launch `ghidraRun`, create a non-shared project (`File → New Project`), then `File → Import File` and select `edgesync`. Ghidra detects the format as `ELF / x86:LE:64:default` ([Ghidra docs: import and analysis](https://github.com/NationalSecurityAgency/ghidra/tree/master/GhidraDocs)).
2. **Run auto-analysis.** Open the file in the CodeBrowser; accept the prompt to analyse. Keep the defaults — the important analyzers here are *Function ID*, *Decompiler Parameter ID*, and *Stack*, which recover function boundaries and signatures in a stripped binary ([Ghidra analysis docs](https://github.com/NationalSecurityAgency/ghidra/tree/master/GhidraDocs)).
3. **Find the entry point and `main`.** Because it is stripped, there is no `main` symbol. Jump to the ELF entry, read the `__libc_start_main` call, and the first argument (loaded into `RDI` via `lea`) is the real `main` ([program entry point](https://en.wikipedia.org/wiki/Entry_point)). In this sample `main` parses `--listen`, sets up the socket, and calls one connection-handler function per `accept()`.
4. **Navigate by strings and xrefs.** `Window → Defined Strings` lists every literal; double-click `"POST /beacon "` to land on it in the Listing, then right-click the string and choose **References → Show References to Address** to reach the code that uses it. The `Ctrl+Shift+F` shortcut does the same, but only acts on the item under the cursor and only when the Listing or Decompiler pane has keyboard focus. This lands you inside the request handler without reading the whole binary.
5. **Read the Decompiler pane.** With a function selected, the right-hand *Decompile* window shows pseudocode. Rename variables and functions as you understand them (`L` on a symbol) so the logic becomes legible — this is the core habit of Ghidra RE ([Functions](https://www.ghidradocs.com/10.2.3_PUBLIC/help/Base/help/topics/FunctionPlugin/Functions.htm)).

For cross-checking a specific routine, a quick `objdump -d -M intel edgesync` ([`objdump(1)`](https://man7.org/linux/man-pages/man1/objdump.1.html)) gives the raw instructions beside Ghidra's reconstruction, which matters for the two arithmetic routines we examine later — Ghidra's decompiler vectorises and reorders them, so the literal assembly is the ground truth.

## The request handler at a glance

Every connection is handled by one function that routes on method and path, answers the three benign routes directly, and sends `POST /beacon` through a token check before anything is released.

```mermaid
flowchart TD
    A["HTTP request parsed"] --> B["Match method + path<br/>(hand-rolled parser)"]
    B --> H["GET /healthz<br/>200 OK · ok"]
    B --> S["GET /status<br/>200 OK · idle JSON"]
    B --> P["POST /beacon<br/>parse token"]
    B --> O["any other route<br/>404 Not Found"]
    P --> D{"token == 8eb29d5f ?"}
    D -->|no| ACK["202 Accepted<br/>beacon acknowledged (decoy)"]
    D -->|yes| REL["200 OK<br/>keystream XOR table -> returns the flag"]
```

Only `POST /beacon` with the correct token reaches the release branch; the other routes and a wrong token return fixed, innocuous responses. In the disassembly this is an obfuscated two-level state machine — two nested jump tables indexed by a parsing-state variable — but it reduces to the flow above ([jump-table dispatch](https://en.wikipedia.org/wiki/Branch_table)).

## Step 3 — Reversing the key-derivation routine

Everything the implant protects hangs off one 32-bit key, `K = 0x8eb29d5f`, produced by a small arithmetic routine (at `0x401ad0`) that takes the constant `0xdeadbeef` as input. Recovering `K` is the crux of the challenge; once you have it, both the token and the flag fall out.

Ghidra's decompiler reconstructs the routine as the code below; because the binary is stripped, the function and its locals carry auto-generated names:

```c
uint FUN_00401ad0(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar2 = 0x1234567;
  uVar1 = (param_1 << 7 | param_1 >> 0x19) + 0x9e3779b9;
  uVar3 = 1;
  do {
    uVar4 = uVar3 + 1;
    uVar1 = (uVar1 << 7 | uVar1 >> 0x19) + *(int *)(&UNK_004022f0 + (ulong)(uVar3 & 3) * 4) ^ uVar2;
    uVar2 = uVar2 + 0x1234567;
    uVar3 = uVar4;
  } while (uVar4 != 0x10);
  return uVar1;
}
```

Cleaned up and renamed, it is the same 15-round mixer:

```c
uint32_t keygen(uint32_t seed) {      // called as keygen(0xDEADBEEF)
    seed = rol32(seed, 7);
    uint32_t c = 0x01234567;
    uint32_t a = seed + 0x9E3779B9;   // asm: lea eax,[rdi-0x61c88647]
    for (int i = 1; i < 16; i++) {    // 15 rounds
        a  = rol32(a, 7);
        a += T[i & 3];                // T = 4 round constants
        a ^= c;
        c += 0x01234567;              // counter steps each round
    }
    return a;
}
```

Two decompilation details are worth calling out, because they are classic Ghidra-reading traps:

- The assembly `lea eax,[rdi-0x61c88647]` looks like a subtraction, but `-0x61c88647` is the same 32-bit value as `+0x9E3779B9`. Reading `lea` as arithmetic (not a memory access) is a standard idiom ([x86 `lea` as add](https://www.felixcloutier.com/x86/lea)).
- The rotate appears in the decompiler as a shift-or pair; recognising `rol`/`ror` from `(x << n) | (x >> (32-n))` is routine ([bit-rotation reference](https://en.wikipedia.org/wiki/Circular_shift)).

The four round constants are **nothing-up-my-sleeve numbers**, which is a strong tell that this is a bespoke mixer rather than a standard cipher. Some examples of constants present in well known ciphers are as follows:

| Constant | Known as | Appears in |
| --- | --- | --- |
| `0x9E3779B9` | golden ratio · 2³² | [TEA delta](https://en.wikipedia.org/wiki/Tiny_Encryption_Algorithm), RC5/RC6 `Q` |
| `0xB7E15163` | *e* · 2³² | [RC5/RC6 `P`](https://en.wikipedia.org/wiki/RC5) |
| `0x243F6A88` | π fractional | [Blowfish P-array](<https://en.wikipedia.org/wiki/Blowfish_(cipher)>) |
| `0x6C62272E` | derived constant | mixer table |

Because the routine has no secret input — the seed is the hard-coded `0xdeadbeef` — it is fully deterministic. You do not need to understand *why* it mixes the way it does; you only need to replay it exactly. Reimplementing those \~10 lines of integer arithmetic in Python yields `K = 0x8eb29d5f`, which the next two sections consume.

> Index subtlety from the assembly: the loop body runs for round counter values 1..15, and the table index is `(round & 3)`, so the constants are visited in the order T\[1\], T\[2\], T\[3\], T\[0\], T\[1\]… Matching the asm here, rather than the tidier decompiler form, is what makes the reimplementation bit-exact.

## Step 4 — Reversing the token gate

The `/beacon` handler only releases the secret when the request's `"token"` equals the lowercase hex of `K`: the legitimate controller token is **`8eb29d5f`**. Everything else gets the bland `{"status":"beacon acknowledged"}` reply.

The gate is not a standalone function; it sits inside the single connection-handler, and the decompiler renders the comparison as vectorized (SSE) byte operations. Cleaned up, the relevant lines reduce to this:

```c
// connection handler  FUN_00401510  (/beacon branch)
char submitted[16];   // copied out of  "token":"..."
char expected[16];

// 0x401758: expected = derived key, formatted as lowercase hex
__snprintf_chk(expected, 9, 1, 9, "%08x", FUN_00401ad0(0xdeadbeef));  // key routine @ 0x401ad0

// 0x4016c0: gate - length must be 8 and all 8 bytes must match (vectorized compare)
if (strlen(submitted) == 8 && *(long *)submitted == *(long *)expected) {
    /* 0x401610: release branch -> decrypt flag, HTTP 200 OK */
}
else {
    /* 0x4017d8: decoy branch -> HTTP 202 Accepted, "beacon acknowledged" */
}
```

Reading the handler, the gate works in three moves:

1. **Extract the token.** The parser finds `"token"` in the request body (`strstr`), skips to the opening quote, and copies the up-to-16 characters up to the next `"` into a stack buffer ([`strstr(3)`](https://man7.org/linux/man-pages/man3/strstr.3.html)). This is the loop near `0x401a65` that stops on `"` or at length 15.
2. **Compute the expected token.** The handler calls `keygen(0xdeadbeef)` and formats the result with `snprintf(buf, 9, "%08x", K)` — the `"%08x"` format string is visible in `.rodata`, and `0x402057`-area strings confirm it ([`snprintf(3)`](https://man7.org/linux/man-pages/man3/snprintf.3.html)). That produces the 8-character string `8eb29d5f`.
3. **Compare.** The two buffers are compared and the result must be *equal* and the supplied token must be exactly 8 bytes long. The decompiler shows this as SSE/`pxor` vector code rather than a `strcmp`, but it is a plain fixed-width equality check ([SSE compare intrinsics](https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html)); only an all-zero XOR (identical bytes) lets execution fall through to the release path.

*Why compare this way? The full-width XOR is **branchless and constant-time**: it inspects all eight bytes no matter where they first differ, so the response time carries no signal about how many leading bytes were correct. A naive byte-by-byte `strcmp` returns early on the first mismatch, which a remote attacker can measure to recover a secret one byte at a time (a classic timing side-channel); the all-at-once check closes that door, the same reason crypto libraries ship a constant-time `memcmp` for secrets. It also keeps a recognisable `strcmp` out of the imports and makes the gate harder to read in a decompiler — both minor wins for an implant guarding a controller token. **The honest caveat: this is just as likely a compiler artifact**. At `-O2`, GCC (here 13.3.0) routinely vectorises a fixed-size 8-byte comparison into exactly this `pxor` pattern, so it may be an optimisation rather than a deliberate hardening choice. Either way the behaviour is identical — all eight bytes match or the request is rejected — so for analysis the takeaway is simply not to be thrown by the vector code; it is an `==` on eight bytes.*

A useful sanity check: `%08x` of `K = 0x8eb29d5f` is literally the token string, so recovering `K` in the previous step *is* recovering the credential. There is no brute force — the token is `0x8eb29d5f` rendered as hex.

Under the hood this gate is a small obfuscated state machine (two nested jump tables in the disassembly, indexed by request-parsing state). The token check is simply the transition that moves the machine from the "acknowledge" state to the "release" state. The next section visualises that routing.

## Step 5 — Reversing the secret-release routine

On a valid token, the handler decrypts the flag on the fly: it expands `K` into a 38-byte keystream and XORs it against a 38-byte table baked into `.data`. The flag is never stored in cleartext — only as `table XOR keystream`.

**Find the ciphertext table.** The release code (around `0x401648`) reads one byte at a time from an address in `.rodata`/`.data`; follow that address in Ghidra (double-click the operand) or dump the section directly ([`objdump -s`](https://man7.org/linux/man-pages/man1/objdump.1.html)):

```
$ objdump -s -j .rodata edgesync   # table at 0x4022c0, 0x26 = 38 bytes
 4022c0 19d2f5d6 18948cf1 039385ae 5b9bf3f8
 4022d0 0d9bf293 40d7fe91 448faf9c 4edee9ce
 4022e0 498fb7d3 babf
```

That the length is `0x26` = 38 is itself a hint: `FLAG{` (5) + 32 hex chars + `}` (1) = 38, matching the stated flag format.

**Recover the keystream function.** A second helper (at `0x401b10`) fills the keystream buffer. Decompiled and renamed, each byte is derived from one of the four bytes of `K` plus the index:

```c
// keystream[i] for i in 0..37
uint8_t ks(int i) {
    uint32_t shift = (i & 3) * 8;        // pick byte 0..3 of K, cycling
    return ((K >> shift) + i) & 0xff;    // that byte, plus the position
}
```

**The decode.** The release loop is then simply:

```c
for (i = 0; i < 38; i++)
    out[i] = table[i] ^ ks(i);
out[38] = 0;   // NUL-terminate, then dprintf() it into the 200 OK response
```

This is a position-dependent XOR / Vigenère-style stream cipher keyed entirely by `K` ([XOR cipher](https://en.wikipedia.org/wiki/XOR_cipher)). Because `K` is known and the table is static, the plaintext is fully determined — no key search, no interaction with the service required. The next section runs it.

## Step 6 — Recovering the flag offline

With the key schedule, keystream, and table understood, a short Python script reproduces all three and prints the flag — no need to run the implant ([Python language reference](https://docs.python.org/3/reference/)). Run it isolated with `python3 -I` so nothing from the working directory is imported.

```python
MASK = 0xFFFFFFFF
def rol32(v, r):
    v &= MASK
    return ((v << r) | (v >> (32 - r))) & MASK

# round constants, read from .data at 0x4022f0 (little-endian)
T = [0x9E3779B9, 0x6C62272E, 0x243F6A88, 0xB7E15163]

def keygen(seed):
    seed = rol32(seed, 7)
    c = 0x01234567
    a = (seed + 0x9E3779B9) & MASK        # lea eax,[rdi-0x61c88647]
    i = 1
    while i != 16:                        # rounds 1..15
        a = rol32(a, 7)
        a = (a + T[i & 3]) & MASK
        a ^= c
        c = (c + 0x01234567) & MASK
        i += 1
    return a & MASK

K = keygen(0xDEADBEEF)
print('K     = 0x%08x' % K)                # -> 0x8eb29d5f
print('token = %08x' % K)                  # -> 8eb29d5f

# ciphertext table from .data at 0x4022c0 (38 bytes)
table = bytes.fromhex(
    '19d2f5d618948cf1039385ae5b9bf3f8'
    '0d9bf29340d7fe91448faf9c4edee9ce'
    '498fb7d3babf')

def ks(i):
    return (((K >> ((i & 3) * 8)) & MASK) + i) & 0xff

flag = bytes(table[i] ^ ks(i) for i in range(len(table)))
print('flag  =', flag.decode())
```

Output:

```
K     = 0x8eb29d5f
token = 8eb29d5f
flag  = FLAG{64dd597013eb5623e6439c55d9c61cb9}
```

The decode yields a clean, well-formed `FLAG{...}` with 32 valid hex characters. That is itself the correctness proof: an incorrect key or keystream would XOR the table into random bytes, not legible ASCII that matches the required format. Reproducing a device's output in your own code like this is the standard way to validate a reversing result.

## Step 7 — Dynamic confirmation

Static analysis already gives the answer; running the implant just confirms the token and the decode end to end. Do this **only inside the isolated VM, bound to loopback** — never expose it on a routable interface ([`curl` manual](https://curl.se/docs/manpage.html)).

The binary takes `--listen host:port` (recovered from the argument-parsing in `main`), so start it on localhost and send the four requests:

```
$ ./edgesync --listen 127.0.0.1:8099 &

$ curl -s http://127.0.0.1:8099/healthz
ok

$ curl -s http://127.0.0.1:8099/status
{"service":"edgesync","state":"idle"}

# wrong token -> bland acknowledgement
$ curl -s -X POST http://127.0.0.1:8099/beacon -d '{"token":"00000000"}'
{"status":"beacon acknowledged"}

# correct token -> the secret
$ curl -s -X POST http://127.0.0.1:8099/beacon -d '{"token":"8eb29d5f"}'
FLAG{64dd597013eb5623e6439c55d9c61cb9}
```

The wrong token returns the decoy `202 Accepted`/`beacon acknowledged`; the derived token `8eb29d5f` crosses the gate and the implant emits the flag in the `200 OK` body. Against the real lab target this is identical — `POST http://IP:8080/beacon` with `{"token":"8eb29d5f"}` returns the same value.

This mirrors how The Broadcaster's implants authenticate a controller: a shared secret derived in-binary, checked before any tasking is honoured, which is exactly the control a responder wants to understand and reproduce.

## The flag and defensive takeaways

**`FLAG{64dd597013eb5623e6439c55d9c61cb9}`**

The protected value the implant releases only to its legitimate controller, recovered by reversing the key schedule rather than by guessing the token.

What a responder should carry away from this sample:

- **Secrets derived in-binary are recoverable.** A hard-coded seed through a deterministic mixer gives the illusion of a secret, but anyone who reads the routine can reproduce both the controller token (`8eb29d5f`) and the payload. Obfuscation slows analysis; it does not protect the value.
- **The disguise is behavioural, not just the name.** `/healthz` and `/status` return innocuous "idle housekeeping" responses; only `/beacon` with the right token does anything. Network detection should focus on the `POST /beacon` request shape and the `202 Accepted` response, not the benign-looking endpoints.
- **Hunt the constants.** The `0x9E3779B9` / `0xB7E15163` family and the `"%08x"` token formatting are reusable detection signatures (YARA on the constant bytes and route strings) across this implant family ([YARA documentation](https://yara.readthedocs.io/)).
- **Static-first pays off.** The entire secret was recovered without detonation; the live service was only used to confirm. That is the safest and most reliable order for untrusted samples.

Indicators for a writeup/report: service name `edgesync`; routes `/healthz`, `/status`, `/beacon`; controller token `8eb29d5f`; round constants listed in Step 3; BuildID `4fdf8ab0e6add917d6f8708bca71450474864197`.

## Appendix — tools and documentation

Consolidated references for the techniques used above.

| Topic | Reference |
| --- | --- |
| Ghidra (download, source) | [ghidra-sre.org](https://ghidra-sre.org/) · [NSA/ghidra on GitHub](https://github.com/NationalSecurityAgency/ghidra) |
| Ghidra installation & classes | [Getting Started](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md) · [GhidraDocs](https://github.com/NationalSecurityAgency/ghidra/tree/master/GhidraDocs) |
| ELF format | [`elf(5)`](https://man7.org/linux/man-pages/man5/elf.5.html) |
| `file` / `strings` / `nm` / `readelf` / `objdump` | [binutils manual](https://sourceware.org/binutils/docs/) · [man7.org](https://man7.org/linux/man-pages/) |
| checksec / pwntools | [pwntools command-line](https://docs.pwntools.com/en/stable/commandline.html) |
| x86-64 instruction reference | [felixcloutier.com/x86](https://www.felixcloutier.com/x86/) |
| `lea` as arithmetic | [`lea`](https://www.felixcloutier.com/x86/lea) |
| Bitwise rotation | [Circular shift](https://en.wikipedia.org/wiki/Circular_shift) |
| Magic constants (TEA/RC5/Blowfish) | [TEA](https://en.wikipedia.org/wiki/Tiny_Encryption_Algorithm) · [RC5](https://en.wikipedia.org/wiki/RC5) · [Blowfish](<https://en.wikipedia.org/wiki/Blowfish_(cipher)>) |
| XOR / stream cipher | [XOR cipher](https://en.wikipedia.org/wiki/XOR_cipher) |
| libc functions (`strstr`, `snprintf`, `strtol`) | [man7.org man3](https://man7.org/linux/man-pages/dir_section_3.html) |
| C sockets (server side) | [`socket(2)`](https://man7.org/linux/man-pages/man2/socket.2.html) · [`bind(2)`](https://man7.org/linux/man-pages/man2/bind.2.html) · [`accept(2)`](https://man7.org/linux/man-pages/man2/accept.2.html) |
| Python | [docs.python.org/3](https://docs.python.org/3/) |
| curl | [curl manual](https://curl.se/docs/manpage.html) |
| Malware lab & network simulation | [SANS](https://www.sans.org/blog/designing-a-malware-analysis-lab-with-remnux) · [REMnux](https://remnux.org/) · [INetSim](https://www.inetsim.org/) · [REMnux network tools](https://docs.remnux.org/discover-the-tools/explore+network+interactions/services) |
| Detection rules | [YARA docs](https://yara.readthedocs.io/) |
