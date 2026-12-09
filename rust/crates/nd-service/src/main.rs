// SPDX-License-Identifier: GPL-2.0-only
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = nd_service::run_cli(&args);
    if code != 0 {
        std::process::exit(code);
    }
}
