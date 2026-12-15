use std::{env, fs, path::PathBuf};
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut pix = Vec::<u8>::new();
    for y in 0..64i32 {
        for x in 0..64i32 {
            let a = (x - 32).abs();
            let b = (y - 32).abs();
            let edge = (a - 18).max(0).pow(2) + (b - 18).max(0).pow(2) > 14 * 14;
            let shield =
                y >= 9 + a / 3 && y < 56 - a * 3 / 4 && a < 21 && (y <= 34 || a * 2 + y < 77);
            let tick = ((x - 21) - (y - 31)).abs() <= 3 && (20..=29).contains(&x)
                || ((x - 29) + (y - 39)).abs() <= 3 && (28..=44).contains(&x);
            pix.extend_from_slice(if edge {
                &[0, 0, 0, 0]
            } else if shield && !tick {
                &[95, 236, 181, 255]
            } else {
                &[15, 33, 42, 255]
            });
        }
    }
    fs::write(out.join("icon.bin"), &pix).unwrap();
    let mut ico = vec![0u8, 0, 1, 0, 1, 0, 64, 64, 0, 0, 1, 0, 32, 0];
    for a in [
        40u32 + 64 * 64 * 4 + 512,
        22,
        40,
        64,
        128,
        0x200001,
        0,
        16384,
        0,
        0,
        0,
        0,
    ] {
        ico.extend(a.to_le_bytes());
    }
    for r in pix.chunks(256).rev() {
        for c in r.chunks(4) {
            ico.extend([c[2], c[1], c[0], c[3]])
        }
    }
    ico.extend([0; 512]);
    let icon = out.join("guard.ico");
    fs::write(&icon, ico).unwrap();
    winresource::WindowsResource::new()
        .set_icon(icon.to_str().unwrap())
        .set("FileDescription", "RustyScan")
        .set("ProductName", "RustyScan")
        .compile()
        .unwrap();
}
