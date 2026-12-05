#![no_main]

use std::{
  collections::VecDeque,
  sync::{Arc, Mutex, OnceLock},
  time::{Duration, Instant},
};

use async_trait::async_trait;
use jsonwebtoken::Algorithm;
use libfuzzer_sys::fuzz_target;
use rath::{JwksFetch, JwksFetchError, JwksFetcher, JwksResolver, MonotonicClock};

fn runtime() -> &'static tokio::runtime::Runtime {
  static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
  RT.get_or_init(|| {
    tokio::runtime::Builder::new_current_thread()
      .build()
      .expect("single-threaded Tokio runtime builds")
  })
}

struct FuzzClock {
  now: Mutex<Instant>,
}

impl FuzzClock {
  fn new(start: Instant) -> Self {
    Self {
      now: Mutex::new(start),
    }
  }

  fn advance(&self, delta: Duration) {
    if let Ok(mut guard) = self.now.lock() {
      *guard += delta;
    }
  }
}

impl MonotonicClock for FuzzClock {
  fn now(&self) -> Instant {
    *self.now.lock().expect("fuzz clock lock")
  }
}

struct FuzzFetcher {
  responses: Mutex<VecDeque<Result<JwksFetch, JwksFetchError>>>,
}

#[async_trait]
impl JwksFetcher for FuzzFetcher {
  async fn fetch(&self, _etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
    self
      .responses
      .lock()
      .expect("fuzz fetcher lock")
      .pop_front()
      .unwrap_or(Err(JwksFetchError::Unavailable))
  }
}

fuzz_target!(|input: &[u8]| {
  if input.len() < 4 {
    return;
  }

  let step_count = usize::from(input[0] % 4) + 1;
  let mut cursor = &input[1..];
  let mut responses = VecDeque::with_capacity(step_count);
  let mut queries = Vec::with_capacity(step_count);

  for _ in 0..step_count {
    if cursor.len() < 4 {
      break;
    }
    let kind = cursor[0];
    let advance_mins = u64::from(cursor[1]);
    let max_age_flag = cursor[2];
    let kid_len = usize::from(cursor[3] % 16);
    cursor = &cursor[4..];

    let kid_split = kid_len.min(cursor.len());
    let (kid_bytes, rest) = cursor.split_at(kid_split);
    cursor = rest;
    let kid = String::from_utf8_lossy(kid_bytes).into_owned();

    let payload_len = if cursor.len() >= 2 {
      let len = usize::from(u16::from_le_bytes([cursor[0], cursor[1]]));
      cursor = &cursor[2..];
      len.min(cursor.len())
    } else {
      cursor.len()
    };
    let (payload, rest) = cursor.split_at(payload_len);
    cursor = rest;

    let max_age = match max_age_flag % 4 {
      0 => None,
      1 => Some(Duration::ZERO),
      2 => Some(Duration::from_secs(u64::from(max_age_flag) * 60)),
      _ => Some(Duration::MAX),
    };
    let etag = (kind & 0x80 != 0).then(|| format!("\"e-{kind}\""));

    let outcome = match kind % 4 {
      0 => Ok(JwksFetch::Modified {
        encoded: payload.to_vec(),
        max_age,
        etag,
      }),
      1 => Ok(JwksFetch::NotModified { max_age, etag }),
      2 => Err(JwksFetchError::Unavailable),
      _ => Err(JwksFetchError::InvalidResponse),
    };

    responses.push_back(outcome);
    queries.push((Duration::from_secs(advance_mins * 10), kid));
  }

  let clock = Arc::new(FuzzClock::new(Instant::now()));
  let fetcher = Arc::new(FuzzFetcher {
    responses: Mutex::new(responses),
  });
  let resolver = JwksResolver::with_clock(fetcher, clock.clone());

  runtime().block_on(async {
    for (idx, (step, kid)) in queries.into_iter().enumerate() {
      clock.advance(step);
      match idx % 4 {
        0 => {
          let _ = resolver.resolve(&kid).await;
        }
        1 => {
          let _ = resolver.resolve_for_algorithm(&kid, Algorithm::RS256).await;
        }
        2 => {
          let _ = resolver.resolve_for_algorithm(&kid, Algorithm::ES256).await;
        }
        _ => {
          let _ = resolver.resolve_for_algorithm(&kid, Algorithm::EdDSA).await;
        }
      }
    }
  });
});
