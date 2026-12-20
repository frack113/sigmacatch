// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Embeds a `VERSIONINFO` resource in the Windows `sigmacatch.exe`: the
//! product name and version a code-signing service checks before it signs
//! (docs/dev/build.md#code-signing). Other targets are left untouched.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let version = env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let out = PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let rc = out.join("version.rc");
    fs::write(&rc, version_rc(&version)).expect("write version.rc");

    // Required: a release executable without its version would be refused
    // by the signing service, so a missing resource compiler fails the build.
    embed_resource::compile_for(&rc, ["sigmacatch"], embed_resource::NONE)
        .manifest_required()
        .expect("compile the VERSIONINFO resource");
}

/// The `.rc` source of the version resource. No `#include`: the constants of
/// `winver.h` are spelled out, so the cross-compiling `llvm-rc` needs no SDK
/// headers.
fn version_rc(version: &str) -> String {
    // `0.10.1-rc.1` → 0,10,1,0: the fixed fields only hold numbers.
    let release = version.split(['-', '+']).next().unwrap_or(version);
    let mut fields: Vec<u16> = release.split('.').map(|n| n.parse().unwrap_or(0)).collect();
    fields.resize(4, 0);
    let fixed = fields
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"1 VERSIONINFO
FILEVERSION {fixed}
PRODUCTVERSION {fixed}
FILEFLAGSMASK 0x3F
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "sigmacatch contributors"
      VALUE "FileDescription", "sigmacatch - real-time Sigma matcher"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "sigmacatch"
      VALUE "LegalCopyright", "MIT License, sigmacatch contributors"
      VALUE "OriginalFilename", "sigmacatch.exe"
      VALUE "ProductName", "sigmacatch"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    )
}
