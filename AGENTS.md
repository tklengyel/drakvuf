# AGENTS.md

Guidance for AI coding agents working on DRAKVUF. All of this is mandatory for code
you create or modify.

## Project snapshot

- DRAKVUF is a virtualization-based, agentless binary analysis system. C and C++17.
- Build system: meson + ninja. clang is required.
- Default meson options include `warning_level=2` and `werror=true`: any compiler
  warning fails the build.
- Dependencies: glib-2.0, libvmi, json-c, and libcheck (for unit tests). If host
  deps are missing, use a prepared build environment (container or CI-like setup)
  rather than skipping the build gate.
- Submodules (`xen/`, `libvmi/`, `dwarf2json/`): initialize with
  `git submodule update --init --recursive`. Do not bump submodule hashes unless
  the task explicitly requires it.
- Upstream is `origin` = https://github.com/tklengyel/drakvuf; pull requests target
  its `main` branch.

## Code organization

- **libdrakvuf (`src/libdrakvuf`)** — the low-level introspection and multiplexing
  layer. Wraps libvmi/Xen behind `drakvuf_init`/`drakvuf_add_trap`/`drakvuf_loop`;
  `vmi.c` dispatches Xen events (BREAKPOINT, MEMACCESS PRE/POST, REGISTER, DEBUG,
  CPUID, IO, CATCHALL_BREAKPOINT) to every matching armed trap and applies register
  modifications returned by callbacks. Guest-OS specifics live behind the osi
  function table (`os.c`, with `win.c`/`linux.c` implementations) and are resolved
  from JSON profiles. `private.h` and `libdrakvuf-injector.h` are internal — plugin
  code including them fails to compile.

- **Multiple targets, no globals.** The design supports operating on multiple
  targets (domains) at the same time: all VM-specific state lives on the
  `drakvuf_t` instance (`struct drakvuf` in `src/libdrakvuf/private.h` — domain id,
  OS data, VMI lock and instance, per-vcpu arrays, traps), and event callbacks find
  their instance through `event->data`, not file-scope statics. Never store
  VM-specific information in globals; attach it to `drakvuf_t` or to the
  trap/event context delivered with it.

- **Plugins (`src/plugins/<name>`)** — self-contained monitoring features that
  safely coexist in one process. Each derives from `plugin` (`stop_impl()`), is
  wired up in `plugins.cpp`/`plugins_ex.cpp`, gated by its `-Dplugin-<name>` meson
  option, and declared in the OS support matrix. Plugins communicate only through
  libdrakvuf traps and state explicitly shared via `plugins_options`. Shared
  plugin-side infrastructure: `src/plugins/helpers` and `src/plugins/output_format`
  (JSON/KVS/CSV/XML event formatting).

- **State ownership is layered.** Low-level VM details live on `drakvuf_t`. Plugin
  management lives on `drakvuf_c` (`src/drakvuf.h`/`drakvuf.cpp`) — the
  orchestrator behind the `drakvuf` binary, holding the `drakvuf_t` instance, the
  `drakvuf_plugins` manager, the injector handle, the output format, and run
  control (loop/pause/resume, `start_plugins()`/`stop_plugins()`). Per-plugin data
  lives on the plugin class itself (e.g. `poolmon` holds its trap, pool-tag tree,
  and output format as members). New state belongs to the layer that owns it.

- **Support libraries** — extracted where a common solution benefits multiple
  plugins: `libhook` (trap-based hook framework; Linux-side plugins), `libusermode`
  (guest user-mode API hooking and instrumentation; apimon, memdump, rpcmon),
  `libinjector` (in-guest code injection for file read/write and process dumps;
  fileextractor, filedelete, procdump/procdump2), `librepl` (embedded Python REPL),
  `xen_helper` (dlopen wrapper over the Xen libraries).

- **Executables** — `drakvuf` (CLI plus the `drakvuf_c` orchestrator), `injector`,
  `proc_stat`, `xtf`, `repl`. `src/dirwatch` and `src/helpers/hiddump` are legacy
  autotools-only helpers, not built by meson.

- **Where new monitoring features go** — a new monitoring capability becomes a new plugin
  directory (wired into `plugins.cpp`, a meson option, the OS matrix), not a core
  change or new library; a capability two plugins need gets extracted into a
  support library rather than duplicated; plugin code never includes libdrakvuf
  internals.

## Branching

Always branch from the latest upstream main:

```bash
git fetch origin
git checkout -B <branch-name> origin/main
```

Never branch from a stale local `main`. The cognitive-complexity CI gate compares
your branch against current `main`; a stale base makes code that upstream has
already refactored look like a regression you introduced, and the gate fails for
reasons unrelated to your change. The whitespace gate likewise diffs against
upstream `main`. Most cognitive-complexity failures come from exactly this stale-base
mistake — fetch before branching, every time.

## Defensive coding: never trust guest-originated values

Everything DRAKVUF reads *from* the guest — bytes fetched through libvmi, syscall
arguments and register values, strings, structure fields parsed out of guest memory,
counts inside linked lists, paths and names carried by events — is hostile input by
default. The analyzed guest actively tries to hide or corrupt its own state, so
malformed and malicious values are not edge cases; they are the norm. Validate before
use:

- **Check every value that leaves the guest.** Guest-supplied lengths, counts,
  offsets, and addresses must be sane before they are used for allocation, indexing,
  or pointer arithmetic: reject negative values where only positive ones are valid,
  reject zero/negative lengths used as loop bounds, sanity-check addresses against
  expected ranges. Check the return status of every `vmi_read_*()` call — a failed
  read leaves the output buffer uninitialized; never use it.

- **Cap every buffer size.** Never size an allocation solely from a guest-controlled
  length. Pair guest-derived sizes with an independent fixed upper bound (the way
  `MAX_DRAKVUF_VCPU` bounds arrays in `src/libdrakvuf/private.h`), and watch for
  integer overflow when multiplying or adding guest lengths and counts — `size_t`
  arithmetic wraps silently and turns a small request into a huge one.

- **Cap every loop bounded by guest data.** When the iteration count comes from guest
  memory (string lengths, array counts, `count` fields), impose an explicit hard
  limit independent of the guest value and handle the cap hit instead of looping
  forever. When walking linked structures in guest memory, guard against cycles: a
  malicious guest can point list entries back at earlier nodes and hang the analyzer,
  so bound traversal steps or track visited nodes.

- **Never copy unchecked lengths into fixed buffers.** When copying guest strings,
  paths, or blobs into stack/static buffers, use an explicit size bound (e.g.
  `snprintf` with `sizeof(buf)`) rather than trusting a guest-provided length in
  `memcpy`.

- **Mind signedness.** Guest-controlled values frequently feed pointer arithmetic
  (`addr_t + offset`) or subtraction-based lengths; a large negative guest value
  becomes a huge unsigned number or a wild address. Clamp or reject before use.

- **Sanity-check parsed structures.** When parsing PE/ELF headers, VAD entries,
  registry values, etc. read from guest memory, confirm
  element counts, header sizes, and offsets fit within the region being walked before
  dereferencing them. Bounds-check every read against the bytes remaining in the
  buffer, and handle odd-sized data explicitly — loops that consume fixed-size chunks
  must not overshoot on a final partial element.

## Resource lifetimes and error-path hygiene

Rules:

- **Free on every exit path.** Every allocation must be released on normal
  completion, error returns, thrown exceptions, and timeouts. Hand-written cleanup
  at each return is error-prone; prefer RAII ownership (`std::unique_ptr`, glib
  automatic cleanup) so ownership cannot be forgotten. Constructors that can throw
  must own their members this way — a throwing constructor leaks everything
  allocated before the throw.
- **Never free the same object twice.** Init/close error paths have historically
  double-freed shared lists. Own each resource exactly once and clear pointers
  after freeing.
- **Initialize before you might free.** A pointer that a later error path may free
  must be initialized first, or the failure path frees garbage.
- **Erase-during-iteration safely.** When removing entries from a map or list while
  walking it, iterate by reference/value rather than invalidating the iterator.
- **Trap and event lifecycle is symmetric.** Every registered trap/event must be
  unregistered or disarmed exactly once on stop(), destruction, and error/timeout
  exits — including traps embedded by plugins and injected bp traps, which have
  caused use-after-free when injection ends early. Track whether a trap was armed
  before freeing it, and clean up even when disarming fails.
- **Release the VMI lock on every path.** Use `vmi_lock_guard` so the lock is always
  released, including paths that manually unlock and then forget on success.

## Guest OS structure layouts vary by version and bit width

Kernel structures differ across OS versions and between 32-bit and 64-bit
guests. Before reading a guest structure field, confirm its offset, width, and
semantics against an authoritative source for each supported version — never reuse
one version's layout for another:

- Some fields belong to a different object than they appear to: e.g.
  `DRIVER_OBJECT.MajorFunction` lives on the driver object, not the device object;
  `_SEGMENT` fields apply to the segment object, not its control area.
- Field widths matter. Reading the wrong width silently corrupts parsing.
- Pick the correct union member based on the lookup/trap type; using the wrong one
  has caused SIGSEGVs in breakpoint injection in the past.
- Version gates: get the comparisons right (an inverted `< 4.19` test silently
  misroutes newer kernels), and don't assume a structure or feature exists on older
  releases. Check WOW/32-bit-on-64-bit paths separately — they index offset arrays
  differently.

## Mandatory quality gates

All code you create or modify must pass these before committing or pushing:

1. **Compiles with default settings**

   ```bash
   meson setup build --native-file llvm.ini   # first time
   ninja -C build
   ```

   Because `werror=true`, warnings are errors — a clean build means zero warnings.

2. **Unit tests**

   ```bash
   meson test -C build
   ```

   Existing libcheck-based suites: `syscalls_check`, `output_format_check`,
   `plugin_utils_check`, `procmon_check` (src/plugins), `userhook_check`,
   `libusermode_printers_check` (src/libusermode).

3. **astyle formatting** — every touched file must match `.astylerc`
   (allman style, 4-space indent, pointers/references aligned to type):

   ```bash
   astyle -Q --options=.astylerc <changed files>
   ```

   No `Formatted ...` lines in the output means the files are clean. If astyle
   reformats anything, the formatted result is what must be committed.

4. **Cognitive complexity** — threshold 25 per function (clang-tidy
   `readability-function-cognitive-complexity`). CI fails if the branch increases
   the number of complex functions or the total complexity relative to current
   `main`. Check with `scripts/complexity.sh` (whole tree, compares against a run
   on `main`) or run clang-tidy over the changed files. Rules:

   - Never increase the complexity of an existing complex function.
   - Never introduce a new complex function.

5. **Whitespace**

   ```bash
   git diff --check origin/main
   ```

   No trailing whitespace, no space-before-tab, and no leftover conflict markers.

6. **Static analysis on touched code** (when applicable):

   - cppcheck over the tree, as enforced by `.github/workflows/cppcheck.yml`:
     `cppcheck --error-exitcode=1 --force -Ilibvmi --include=libvmi/libvmi/libvmi.h ./src`
     (requires the libvmi submodule to be initialized).
   - cpplint applies to `src/plugins/plugins.cpp`, `src/plugins/plugins_ex.cpp`,
     `src/plugins/output_format/*`, `src/libusermode/*`, and `src/libhook/*`,
     with the filters listed in `.github/workflows/cpplint.yml`.

## Refactoring discipline

- When a gate forces a refactor (typically cognitive complexity), refactor narrowly:
  only the code you added or modified.
- Do not refactor unrelated sections of the project just to pass a gate. Unrelated
  cleanup belongs in a separate change, discussed separately with the maintainer.
- Keep diffs minimal and scoped to the stated bug or feature.

## Commit messages

Every commit must clearly state, in the subject and/or body:

1. **What it does** — the bug being fixed or the feature being added, named plainly.
2. **A summary of the changes made.**
3. **The tests performed to validate the work** — build, unit tests, gate checks
   run, and anything validated on a Xen-capable environment.

No fixed subject style or section headings are required, but all three elements
must be present and unambiguous: a reviewer should be able to tell what broke, what
changed, and how it was verified without reading the diff.

Only reference existing issues or PRs with #-tags. Any other use of #<number> will
be linking to non-related issue, so avoid it.

## Unit tests alongside bug fixes

- Where possible, add a unit test alongside the bug fix, using the existing
  libcheck pattern: a check source (e.g. `src/plugins/<plugin>/check.cpp`), an
  executable and `test()` entry in the relevant `meson.build`, then
  `meson test -C build`.
- Behavior that requires a live guest or Xen cannot be unit-tested in a plain
  build environment. Say so explicitly in the commit's "tests performed" notes and
  validate such changes on a Xen-capable environment instead of claiming coverage
  you don't have.

## PRs

PRs follow the Commit messages guidance, expanded to cover the whole branch when it
contains multiple commits:

- **Title** — clearly and succinctly identify the change.
- **Description** — state the overall goal of the PR, what changed, and what tests
  were run.
- **Per-patch summary** — include one for multi-commit branches; skip it when the
  branch is a single patch.
