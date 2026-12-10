# Assembly function contract (x86-64)

Every assembly routine the client links obeys this page. A routine that needs an exception states it in its own header comment and in its Lean specification.

## Calling convention

- **System V AMD64**, on Linux and macOS. Win64 is not supported.
- Integer and pointer arguments in `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`, in that order. At most six arguments, none on the stack, none in vector registers.
- Result in `rax` (and `rdx` for a second word). Larger results are written through a pointer argument.
- **Callee-saved**, restored before `ret`: `rbx`, `rbp`, `r12`–`r15`, and `rsp`.
- **Caller-saved**, free to clobber: `rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8`–`r11`, all `xmm`/`ymm`/`zmm` registers, and the status flags.
- The direction flag is clear on entry and on return.
- A routine that touches `ymm` or `zmm` runs `vzeroupper` before it returns.

## Stack

- On entry `rsp + 8` is a multiple of 16 and `(rsp)` holds the return address.
- A routine states how many bytes below `rsp` it uses, counting pushes and any red-zone use. Zero is the default and preferred.
- Routines are leaves: no `call` out of the file, no system calls, no indirect jumps.

## Memory

- A buffer is passed as a pointer and a length in bytes, or as a pointer to a size fixed by the routine (a 32-byte chunk, a 64-byte pair).
- The routine reads only its input buffers and writes only its output buffers, within the stated lengths. It never reads past a length to round up to a word or a vector.
- The caller guarantees that every stated region is mapped and that an input stays unchanged for the call. The routine cannot fault on valid arguments.
- Output regions do not overlap input regions unless the routine says it works in place.
- No alignment is assumed; unaligned loads and stores (`movdqu`) are used unless the routine states an alignment.
- No mutable global state. Constants live in read-only data, addressed relative to `rip`.
- A length of zero is valid and touches no memory.

## CPU features

- The baseline is x86-64 with SSE2. Anything more (SSSE3, SSE4.1, SHA-NI, AVX2, BMI2, ...) is named in the routine's header.
- The Rust wrapper checks the features at run time, once, and otherwise calls the portable implementation. An assembly routine never checks features itself.

## Source form

- AT&T syntax, one routine per `.S` file, entry label equal to the file name.
- The same file is read by the Lean proof (Kraken `include_x64`) and by the Rust build (`global_asm!`), so the proven text is the assembled text. Only instructions and directives that both accept may appear.
- The Rust wrapper is the only caller. It is a safe function that turns slices into pointer and length and upholds the memory rules above.

## What must be proven and tested before a swap

1. **L2:** a Kraken procedure specification (`ProcSpec` with `SysV.Call` and `SysV.Ret`) stating the result, the final memory, the preserved registers and the stack bound, proved with no `sorry`, no added axioms and no `native_decide`.
2. **L1:** differential tests against the Rust implementation it replaces, on random inputs and on every boundary length.
3. The client's vectors pass with the routine switched in.

Kraken's model leaves out faults, virtual memory, segment registers and concurrency. The memory rules above are what make that sound for our routines: every access stays inside a region the caller owns for the duration of the call.

Secret-dependent timing is outside this contract. A routine that handles secrets must say how it is constant-time; no current routine does.
