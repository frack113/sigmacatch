# macOS dev VM

Two macOS guests share this job, and neither is a gate — CI's `macos-latest`
(arm64) and `macos-15-intel` runners stay the authority:

| Guest | Machine | Job | SSH |
|---|---|---|---|
| Tahoe on QEMU/KVM, this page | x86_64, host virtualisation | **builds, lints, tests** the `macos` feature and cross-builds arm64 | `127.0.0.1:2222` |
| `mac-arm64` (local arm64 guest) | arm64, TCG-emulated, `reims-vgpu` | **runs** arm64 binaries and the Endpoint Security runtime | `127.0.0.1:2223` |

One guest at a time: both take 8 vCPU, and the TCG guest competes with the
host's KVM guest for the same cores. The x86_64 guest is the macOS analogue of
the [Windows dev VM](../windows/vm.md).

## What is on it

- **macOS Tahoe 26.7.3** (25G342), installed fresh from its own BaseSystem
  (OSX-KVM `fetch-macOS-v2.py --shortname tahoe` + `dmg2img`). Installer
  language French, keyboard AZERTY — set the layout at install time; with a
  QWERTY guest the keys send different characters.
- Disk: a `macos.qcow2` outside the project tree, with a qcow2 internal
  snapshot **`clean-install`** taken right after installation, before any
  provisioning (VM stopped, `qemu-img snapshot -c`). It holds a bare system:
  SSH by key works and `frack113` is in `admin`, but nothing else is set up.
- Boot script `sigmacatch-macos-boot.sh` (8 GiB RAM, 8 vCPU, monitor on a unix
  socket, SSH forward `tcp/2222 → 22`).
- A local guest account with an SSH key in `authorized_keys`.
- **A Rust toolchain inside the guest**: `rustc`/`cargo` 1.100.0 on
  `stable-x86_64-apple-darwin`, Xcode CommandLineTools (Apple clang 21). The
  guest builds, lints and tests the `macos` feature itself — `cargo build
  --locked --target x86_64-apple-darwin -p sigmacatch --no-default-features
  --features macos --all-targets`, `cargo clippy --all-targets
  --no-default-features --features macos -- -W warnings`, `cargo test --locked
  -p sigmacatch --no-default-features --features macos`. `clippy` and `rustfmt`
  are separate components: `rustup component add clippy rustfmt`.
- **arm64 compiles here too**: `rustup target add aarch64-apple-darwin`, then
  `cargo build --locked --target aarch64-apple-darwin -p sigmacatch
  --no-default-features --features macos`. The macOS SDK is universal, so the
  guest's own Apple clang links the arm64 binary; `cargo test --target
  aarch64-apple-darwin --no-run` compiles the test binaries without trying to
  execute them (an Intel guest cannot run arm64). This is the local arm64
  *compile* check; the binary itself runs on the `mac-arm64` guest or in CI.
- A macOS binary cannot be produced from a Linux host — no Apple SDK, no linker
  — so this guest is the local alternative to the macOS CI jobs, for both
  architectures. The Endpoint Security *runtime* still needs root and an
  interactive TCC approval (see [Build](../build.md)).
- Auto-updates fully locked (system and user plists: check/download/install/
  critical all false). Re-verify the locks after any update attempt — a
  Sequoia VM got force-upgraded to Tahoe despite the locks.

### arm64: CI, or reims-vgpu

Upstream QEMU has no usable arm64 macOS machine on this x86_64 host: `vmapple`
needs an Apple Silicon host and a macOS 12 Virtualization.framework guest, and
[`cylance/macos-arm64-emulation`](https://github.com/cylance/macos-arm64-emulation)
only boots an arm64e kernel/ramdisk.

[`reims-vgpu`](https://github.com/steelbrain/reims-vgpu) is the exception: it
ships a patched QEMU, the Ambrosia firmware and a Vulkan vGPU, and runs arm64
macOS 14–27 under TCG on x86_64 Linux (14, 15 and 26 tested), with graphics on
the host GPU. It is beta, needs Linux 7.2+, KVM, Vulkan and `/dev/udmabuf`, and
TCG makes CPU-heavy builds slow; it also downloads a ~25 GB IPSW. UTM, Tart,
VirtualBuddy and Anka need Apple Silicon for macOS guests; OSX-KVM and
Docker-OSX are x86_64-only.

The local `mac-arm64` guest, created with `reims-ctl` on this host, is that
exception in practice: 8 vCPU, 12 GiB, one `reims-vgpu` display, its own disk
images in the tool's VM directory. Add an SSH forward on port 2223 (2222 belongs
to the x86_64 guest) and enable Remote Login inside the guest (`System Settings > General > Sharing`, or `sudo systemsetup -setremotelogin on` from a Terminal).

It has its own toolchain since 2026-11-29 — Command Line Tools (Apple clang
21.0.0, installed with `softwareupdate -i "Command Line Tools for Xcode 27.2"`)
and Rust 1.100.1 installed natively with rustup — so it builds, lints and tests
the way the `macos-latest` runner does, and TCG only makes it slow. Measured on
this host in November 2026 (0.12.0 development), 8 vCPU,
`-p sigmacatch --no-default-features --features macos`, `--locked`, after the
dependency download:

| Step | arm64 guest (TCG) | x86_64 guest (KVM) |
|---|---|---|
| `cargo build --all-targets` | 25 min 04 | ~1 min 20 |
| `cargo test` | 12 min 12 | ~1 min |
| `cargo clippy -- -W warnings` | 7 min 45 | ~2 min |

`cargo test` there is the arm64 run: 19 suites, 54 tests, all passing; `clippy`
reports zero warnings. That makes the guest an arm64 **build and test** box, not
just a binary runner — and its binary is the one to try with root and a TCC
approval for the Endpoint Security runtime, which `macos-latest` cannot do
either. `macos-latest` remains the release gate.

## The settings that are load-bearing

### SMC device must stay disabled

QEMU's `isa-applesmc` only implements `APPLESMC_READ_CMD`; macOS ≥ 15.4
enumerates SMC keys by index, which panics on Tahoe (`kSMCBadCommand 0x82`).
Do **not** add `-device isa-applesmc`: the `VirtualSMC.kext` already enabled
in OSX-KVM's OpenCore supplies the OSK keys. The fallback symptom of a
re-added device is boot stuck at `AppleKeyStore operation failed`.

### CPU model

The working model on an AMD Ryzen host is **`Skylake-Client,-hle,-rtm`**
(the trailing flags matter on hosts without those features). `Haswell-noTSX`
panics or hangs. Keep `boot-args = keepsyms=1 -v debug=0x100` in
`OpenCore/config.plist` so panic text stays on screen instead of
auto-rebooting — that is deliberate for a dev VM.

### Unattended boot

Three things are needed for the VM to boot macOS on its own; the first two
look like the same symptom, which is why all three are written down:

1. **Installer media detached** from the boot script (`BaseSystem.img` was
   still attached on `sata.3`, so a second bootable volume showed up). The
   two lines are commented out in `sigmacatch-macos-boot.sh`; re-attach them
   to reinstall.
2. **`Misc/Boot/ShowPicker=false`** in `OpenCore/config.plist` — necessary
   but not sufficient.
3. **Matching OVMF varstore size** — the real root cause. OSX-KVM's own boot
   scripts pair `OVMF_CODE_4M.fd` (3 653 632 bytes) with a 128 KiB
   `OVMF_VARS-*.fd`; a 4 MiB firmware needs a **540 672-byte** varstore
   (3 653 632 + 540 672 = 4 MiB). With a mismatch the firmware rejects the
   store and reinitialises NVRAM on **every** boot, so OpenCore can never
   keep its default entry and every cold start falls back to the picker.

   The varstore is kept **outside** the git clone, next to the other VMs'
   NVRAM, so QEMU's writes never dirty OSX-KVM:

   ```sh
   qemu-img convert -O raw /usr/share/edk2/ovmf/OVMF_VARS_4M.qcow2 \
     ../nvram/macos_VARS_4M.fd     # 540672 bytes, outside the git clone
   # boot script: -drive if=pflash,format=raw,file="$OVMF_VARS"
   ```

   Then select **MacOS** once in the picker and press **Ctrl+Enter** (not
   Enter; with `Misc/Security/AllowSetDefault=true`) to store it as the
   default. Plain Enter boots the entry but does not store it, so the picker
   comes back on the next cold start. After that, cold starts go straight to
   the Apple logo.

   Rollback to a virgin NVRAM: delete `nvram/macos_VARS_4M.fd`, re-run the
   `qemu-img convert` above; the next boot needs one manual selection again.
   On the guest side, `sudo nvram -d <var>` removes a variable.

## Rebuilding the EFI image

Edit `OpenCore/config.plist` (python `plistlib`), then rebuild without sudo:

```sh
cd OpenCore && ./opencore-image-ng.sh --cfg config.plist --img OpenCore.qcow2.new
```

The libguestfs direct backend works as a user; only the script's trailing
`sudo rm` cleanup fails (cosmetic).

## Resetting

The VM is not a libvirt domain, so there is no `virsh` snapshot/reset.
Clean-room rollback is the qcow2 internal snapshot: stop QEMU, then
`qemu-img snapshot -a clean-install`.

This rollback is the first step of a validation round: before the first test
the VM returns to `clean-install`, so that rounds run on the same state instead
of inheriting what the previous one left. `snapshot -a` rewrites the disk in
place and keeps no copy of the replaced state. `clean-install` is a bare
system, so everything a round needs is set up again before it starts: the
passwordless sudoers rule, the Command Line Tools, rustup (stable, `clippy`,
`rustfmt`, the `aarch64-apple-darwin` target), the project mirror and the
rules clone, and the `id_sigmacatch` key with `~/.ssh/config`.
