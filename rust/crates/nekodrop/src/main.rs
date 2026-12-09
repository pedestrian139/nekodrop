// SPDX-License-Identifier: GPL-2.0-only
//! Compatibility launcher shim (`nekodrop.exe`) forwarding legacy shortcuts, pinned icons,
//! `--background`, `--send FILE...`, `--unregister`, and `nekodrop:` URIs to Turbo executables.

use nd_bus::bus::BusCommand;
use nd_bus::protocol::ProtocolId;
use nd_ipc::pipe::DEFAULT_PIPE_NAME;
use nd_ipc::wire::{ClientKind, IpcMessage};
use std::path::PathBuf;
use std::process::Command;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShimAction {
    Selftest,
    Background,
    Unregister,
    Uri(String),
    Send(Vec<String>),
    OpenUi,
}

pub fn parse_args(args: &[String]) -> ShimAction {
    if args.iter().any(|a| a == "--selftest") {
        return ShimAction::Selftest;
    }
    if args.iter().any(|a| a.eq_ignore_ascii_case("--background")) {
        return ShimAction::Background;
    }
    if args.iter().any(|a| a.eq_ignore_ascii_case("--unregister")) {
        return ShimAction::Unregister;
    }
    if let Some(uri) = args.iter().find(|a| a.to_ascii_lowercase().starts_with("nekodrop:")) {
        return ShimAction::Uri(uri.clone());
    }
    if let Some(pos) = args.iter().position(|a| a.eq_ignore_ascii_case("--send")) {
        return ShimAction::Send(args[pos + 1..].to_vec());
    }
    ShimAction::OpenUi
}

pub fn parse_answer_uri(uri: &str) -> Option<(String, bool)> {
    let rest = uri.strip_prefix("nekodrop:answer?")?;
    let mut id = None;
    let mut accept = false;
    for pair in rest.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "id" {
                id = Some(v.to_string());
            } else if k == "accept" {
                accept = v == "1" || v.eq_ignore_ascii_case("true");
            }
        }
    }
    id.map(|i| (i, accept))
}

fn sibling_exe(name: &str) -> Option<PathBuf> {
    let cur = std::env::current_exe().ok()?;
    let p = cur.parent()?.join(name);
    p.exists().then_some(p)
}

fn dispatch_answer(id: String, accept: bool) {
    let rt = tokio::runtime::Runtime::new().expect("tokio");
    rt.block_on(async move {
        #[cfg(windows)]
        {
            if let Ok((mut client, _)) =
                nd_ipc::pipe::win::PipeClient::connect(DEFAULT_PIPE_NAME, ClientKind::Cli).await
            {
                let _ = client
                    .send(&IpcMessage::Command(BusCommand::Answer {
                        protocol: ProtocolId::AirDrop,
                        id,
                        accept,
                    }))
                    .await;
            }
        }
    });
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        ShimAction::Selftest => {
            assert_eq!(parse_args(&["--background".into()]), ShimAction::Background);
            assert_eq!(
                parse_answer_uri("nekodrop:answer?id=abc&accept=1"),
                Some(("abc".into(), true))
            );
            println!("nekodrop shim selftest ok");
        }
        ShimAction::Background => {
            if let Some(tray) = sibling_exe("nekotray.exe") {
                let _ = Command::new(tray).arg("--background").spawn();
            }
        }
        ShimAction::Unregister => {
            #[cfg(windows)]
            {
                use windows::core::w;
                use windows::Win32::System::Registry::{RegDeleteTreeW, HKEY_CURRENT_USER};
                unsafe {
                    let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w!("Software\\Classes\\nekodrop"));
                }
            }
        }
        ShimAction::Uri(uri) => {
            if let Some((id, accept)) = parse_answer_uri(&uri) {
                dispatch_answer(id, accept);
            } else if let Some(ui) = sibling_exe("nekoui.exe") {
                let _ = Command::new(ui).arg(uri).spawn();
            }
        }
        ShimAction::Send(files) => {
            if let Some(ui) = sibling_exe("nekoui.exe") {
                let _ = Command::new(ui).arg("--send").args(files).spawn();
            }
        }
        ShimAction::OpenUi => {
            if let Some(tray) = sibling_exe("nekotray.exe") {
                let _ = Command::new(tray).arg("--background").spawn();
            }
            if let Some(ui) = sibling_exe("nekoui.exe") {
                let _ = Command::new(ui).spawn();
            }
        }
    }
}
