use artexpot_regress::det_runner;
use artexpot_shield::sink::WebhookBlockSink;
use proptest::prelude::*;

#[test]
fn prop_0851184_webhook_sink_debug_redacts_secret() {
    let mut runner = det_runner(0x08511841, 24);
    let strat = "[A-Za-z0-9]{12,32}";
    runner
        .run(&strat, |secret| {
            let sink =
                WebhookBlockSink::new("http://127.0.0.1:18080/webhook", secret.clone(), 500, 30)
                    .unwrap();
            let dbg = format!("{sink:?}");
            prop_assert!(
                !dbg.contains(&secret),
                "WebhookBlockSink Debug output must never leak plaintext secret"
            );
            prop_assert!(
                dbg.contains("[REDACTED]"),
                "WebhookBlockSink Debug output must contain [REDACTED]"
            );
            Ok(())
        })
        .unwrap();
}
