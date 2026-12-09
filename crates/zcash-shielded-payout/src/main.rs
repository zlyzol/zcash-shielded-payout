use std::env;
use std::process;

use zcash_shielded_payout::{
    decode_zcash_address, maya_protocol_policy, narrow_to_shielded_ua, near_intents_1click_policy,
    resolve_shielded_payout, PayoutContext, ZcashNetwork, TYPECODE_ORCHARD, TYPECODE_SAPLING,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "Usage:\n  zsp decode <address>\n  zsp narrow <ua> [orchard|orchard+sapling]\n  zsp resolve <near|maya> <address> [source_chain]"
        );
        process::exit(2);
    }

    match args[1].as_str() {
        "decode" => match decode_zcash_address(&args[2]) {
            Ok(d) => println!("{}", serde_json::to_string_pretty(&d).unwrap()),
            Err(e) => {
                eprintln!("error: {e}");
                process::exit(1);
            }
        },
        "narrow" => {
            let mode = args.get(3).map(String::as_str).unwrap_or("orchard");
            let allowed = match mode {
                "orchard" => vec![TYPECODE_ORCHARD],
                "orchard+sapling" => vec![TYPECODE_ORCHARD, TYPECODE_SAPLING],
                other => {
                    eprintln!("unknown mode: {other}");
                    process::exit(2);
                }
            };
            match narrow_to_shielded_ua(&args[2], &allowed, false) {
                Ok(n) => println!("{}", serde_json::to_string_pretty(&n).unwrap()),
                Err(e) => {
                    eprintln!("error: {e}");
                    process::exit(1);
                }
            }
        }
        "resolve" => {
            if args.len() < 4 {
                eprintln!("Usage: zsp resolve <near|maya> <address> [source_chain]");
                process::exit(2);
            }
            let policy = match args[2].as_str() {
                "near" => near_intents_1click_policy(),
                "maya" => maya_protocol_policy(),
                other => {
                    eprintln!("unknown provider: {other}");
                    process::exit(2);
                }
            };
            let ctx = PayoutContext {
                network: ZcashNetwork::Mainnet,
                source_chain: args.get(4).cloned(),
                memo_overhead_bytes: if args[2] == "maya" { 12 } else { 0 },
            };
            let res = resolve_shielded_payout(&args[3], &policy, &ctx);
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        other => {
            eprintln!("unknown command: {other}");
            process::exit(2);
        }
    }
}
