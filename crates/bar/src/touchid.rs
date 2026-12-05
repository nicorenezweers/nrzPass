//! Touch ID per LocalAuthentication (Rueckfall: Geraete-Passwort).

use crate::core::Confirm;
use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use std::sync::mpsc;

pub struct TouchId;

/// `LAErrorUserFallback`: Nutzer waehlte im Touch-ID-Dialog "Passwort verwenden".
const USER_FALLBACK: isize = -3;

enum Outcome {
    Ok,
    Fallback,
    Denied,
}

fn evaluate(policy: LAPolicy, reason: &str) -> Outcome {
    let (tx, rx) = mpsc::channel();
    let ctx = unsafe { LAContext::new() };
    let reason = NSString::from_str(reason);
    let block = RcBlock::new(move |ok: Bool, err: *mut NSError| {
        let code = unsafe { err.as_ref() }.map(|e| e.code());
        let _ = tx.send(if ok.as_bool() {
            Outcome::Ok
        } else if code == Some(USER_FALLBACK) {
            Outcome::Fallback
        } else {
            Outcome::Denied
        });
    });
    unsafe { ctx.evaluatePolicy_localizedReason_reply(policy, &reason, &block) };
    rx.recv().unwrap_or(Outcome::Denied)
}

impl Confirm for TouchId {
    fn confirm(&self, reason: &str) -> bool {
        let bio_possible = unsafe { LAContext::new().canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics) }.is_ok();
        let first = if bio_possible { LAPolicy::DeviceOwnerAuthenticationWithBiometrics } else { LAPolicy::DeviceOwnerAuthentication };
        match evaluate(first, reason) {
            Outcome::Ok => true,
            Outcome::Fallback => matches!(evaluate(LAPolicy::DeviceOwnerAuthentication, reason), Outcome::Ok),
            Outcome::Denied => false,
        }
    }
}
