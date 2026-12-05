#![no_main]

use libfuzzer_sys::fuzz_target;
use rath::{CallbackCode, PkcePair, ProviderKind, VkIdService, pkce_challenge};

fuzz_target!(|input: &[u8]| {
  let Ok(text) = std::str::from_utf8(input) else {
    let _ = serde_json::from_slice::<ProviderKind>(input);
    return;
  };

  let challenge = pkce_challenge(text);
  assert_eq!(challenge.len(), 43);
  assert!(
    challenge
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
  );

  let pair = PkcePair::from_verifier(text);
  assert_eq!(pair.verifier(), text);
  assert_eq!(pair.challenge(), challenge);
  assert!(format!("{pair:?}").contains("[REDACTED]"));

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
