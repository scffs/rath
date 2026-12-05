#![no_main]

use libfuzzer_sys::fuzz_target;
use rath::{
  CallbackCode, CsrfState, Nonce, OAuthErrorCode, PkcePair, PkceVerifier, ProviderKind,
  VkIdService, parse_callback,
};

fuzz_target!(|input: &[u8]| {
  let Ok(text) = std::str::from_utf8(input) else {
    let _ = serde_json::from_slice::<ProviderKind>(input);
    return;
  };

  if let Ok(verifier) = PkceVerifier::new(text) {
    let challenge = verifier.challenge();
    assert_eq!(challenge.as_str().len(), 43);
    assert!(
      challenge
        .as_str()
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );

    let pair = PkcePair::from_verifier(verifier);
    assert_eq!(pair.verifier().as_str(), text);
    assert_eq!(pair.challenge(), challenge);
    assert!(format!("{pair:?}").contains("[REDACTED]"));
    assert!(!format!("{pair:?}").contains(text));
  }

  let _ = CsrfState::new(text);
  let _ = Nonce::new(text);
  let code = OAuthErrorCode::from_wire(text);
  assert_eq!(code.as_str(), text);

  if let Ok(kind) = text.parse::<ProviderKind>() {
    assert_eq!(kind.as_str(), text);
    assert_eq!(kind.to_string(), text);
    let encoded = serde_json::to_string(&kind).expect("ProviderKind serializes");
    let decoded: ProviderKind = serde_json::from_str(&encoded).expect("ProviderKind deserializes");
    assert_eq!(decoded, kind);
  }

  let _ = serde_json::from_str::<ProviderKind>(text);

  if let Ok(service) = text.parse::<VkIdService>() {
    assert_eq!(service.as_str(), text);
    assert_eq!(service.to_string(), text);
  }

  let _ = parse_callback(
    ProviderKind::VkId,
    [("code", text), ("state", text), ("device_id", text)],
  );
  let _ = parse_callback(
    ProviderKind::Github,
    [("error", text), ("error_description", text)],
  );

  let secret_code = format!("fuzz-secret-code-{text}");
  let secret_device = format!("fuzz-secret-device-{text}");
  for callback in [
    CallbackCode::Telegram {
      code: secret_code.clone(),
    },
    CallbackCode::Yandex {
      code: secret_code.clone(),
    },
    CallbackCode::VkId {
      code: secret_code.clone(),
      device_id: Some(secret_device.clone()),
    },
    CallbackCode::Github {
      code: secret_code.clone(),
    },
  ] {
    let rendered = format!("{callback:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains(&secret_code));
    assert!(!rendered.contains(&secret_device));
  }
});
