//! C ABI onto the shared OHTTP client core (`zodl-ohttp-client`, `ClientProfile::IOS`).
//!
//! The Swift SDK keeps the I/O of an Oblivious HTTP exchange (URLSession or Tor, the relay
//! tables, the key-configuration cache, the retry loop) and delegates everything that is
//! protocol to the core: the signed key-configuration envelope and the key selection, the
//! Binary HTTP codec, the HPKE sealing, the classification of the relay's answer and the
//! opening of the sealed response.
//!
//! Per request there are two calls, [`zcashlc_ohttp_encapsulate`] before the post and
//! [`zcashlc_ohttp_complete`] after it, and one [`zcashlc_ohttp_verify_key_config`] per key
//! fetch.
//!
//! The response secret never crosses the boundary. [`zcashlc_ohttp_encapsulate`] boxes the
//! chunked `ChunkedResponseOpener` and returns an opaque [`OhttpOpener`] handle;
//! [`zcashlc_ohttp_complete`] takes that handle by value, consumes it whatever the outcome, and
//! so the single-use rule of the core holds across the boundary. A handle whose post failed
//! before `complete` is called is released with [`zcashlc_ohttp_opener_free`]. Every attempt
//! must call `zcashlc_ohttp_encapsulate` again: the gateway answers a repeated nonce with 409.
//!
//! A response read as it arrives (a server-sent event stream) takes the opener to
//! [`zcashlc_ohttp_stream_decoder`] instead, once [`zcashlc_ohttp_answer_is_sealed`] has said the
//! relay's answer is a sealed one; [`zcashlc_ohttp_stream_push`] and
//! [`zcashlc_ohttp_stream_finish`] then decode it chunk by chunk.
//!
//! Errors follow the crate's convention: a failed call returns null and leaves the error in the
//! thread-local last error. The text is the core's fixed `Display` of the failure, which does not
//! quote the request or the response body.
//!
//! Gateway hosts, relay URLs, keys DNS names and signing keys are the configuration the app
//! installed with [`zcashlc_ohttp_configure`](crate::ohttp_config::zcashlc_ohttp_configure);
//! nothing is compiled in. A host is matched against the configured gateways ignoring ASCII case.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::AssertUnwindSafe;
use std::ptr;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use ffi_helpers::panic::catch_panic;
use zodl_ohttp_client::{
    BhttpRequest, BhttpResponse, ChunkedResponseDecoder, ChunkedResponseOpener, ClientProfile,
    KeyConfig, Network, NetworkRule, OhttpNetworks, OuterOutcome, OuterResponse, PqFloor,
    RelayBackoff, RelayProbe, RelaySelector, ResponseEvent, SuiteKeyConfig, check_size,
    classify_outer_response, encapsulate_chunked_request, encode_bhttp_request,
    encode_bhttp_request_for_suite, envelope_v2_url, pack_fields, relay_status_answered,
    relay_status_fails_over, signed_config_url, unpack_fields, verify_signed_config,
};

use crate::ohttp_config::installed_networks;
use crate::ohttp_pq;

/// Typed local metadata from the immediately preceding complete/push/finish call.
/// Only an authenticated decoded head can populate http_status and retry_not_before_ns.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FfiOhttpDecodeOutcome {
    pub kind: u32,
    pub http_status: u16,
    pub retry_not_before_ns: u64,
}

thread_local! {
    static LAST_GRPC_STATUS: std::cell::Cell<i32> = const { std::cell::Cell::new(-1) };
    static LAST_DECODE_OUTCOME: std::cell::Cell<FfiOhttpDecodeOutcome> = const {
        std::cell::Cell::new(FfiOhttpDecodeOutcome { kind: 5, http_status: 0, retry_not_before_ns: 0 })
    };
}

/// Copy immediately after complete/push/finish on the same thread, before cleanup or other calls.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_last_decode_outcome() -> FfiOhttpDecodeOutcome {
    LAST_DECODE_OUTCOME.get()
}

/// 2 means truncated transport, 3 configuration, 4 rejected response, 5 inconclusive.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_last_failure_kind() -> u32 {
    LAST_DECODE_OUTCOME.get().kind
}

/// Authenticated canonical gRPC status from the immediately preceding decode call.
/// -1 means absent or invalid; zero does not establish complete-body success.
/// Copy on the same thread before cleanup, alongside the legacy decode outcome.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_last_grpc_status() -> i32 {
    LAST_GRPC_STATUS.get()
}

fn reset_decode_outcome() {
    LAST_GRPC_STATUS.set(-1);
    LAST_DECODE_OUTCOME.set(FfiOhttpDecodeOutcome {
        kind: 5,
        ..Default::default()
    });
}

fn classified_decode(error: zodl_ohttp_client::Error) -> zodl_ohttp_client::Error {
    let mut outcome = LAST_DECODE_OUTCOME.get();
    outcome.kind = match &error {
        zodl_ohttp_client::Error::Truncated => 2,
        zodl_ohttp_client::Error::KeyConfig(_) | zodl_ohttp_client::Error::Seal(_) => 3,
        _ => 4,
    };
    LAST_DECODE_OUTCOME.set(outcome);
    error
}

use crate::{
    free_ptr_from_vec, ptr_from_vec, unwrap_exc_or, unwrap_exc_or_null, zcashlc_string_free,
};

/// The `kind` of an [`OhttpOutcome`]: the sealed answer opened.
const OUTCOME_RESPONSE: u32 = 0;
/// The `kind` of an [`OhttpOutcome`]: an outer `400`/`422`, the gateway may not know the key
/// configuration. The cached one is dropped so that the next request fetches it afresh; this
/// request is refused and never sent again.
const OUTCOME_REFETCH_KEY: u32 = 1;
/// The `kind` of an [`OhttpOutcome`]: the relay or the gateway refused the request.
const OUTCOME_REFUSED: u32 = 2;
/// The `kind` of an [`OhttpOutcome`]: a success status not labelled `message/ohttp-chunked-res`.
const OUTCOME_WRONG_MEDIA_TYPE: u32 = 3;

/// Opens the response to one sealed request, and no other.
///
/// Obtained from [`zcashlc_ohttp_encapsulate`]. Single use: [`zcashlc_ohttp_complete`] consumes
/// it, and [`zcashlc_ohttp_opener_free`] releases one that was never completed. The secret it
/// holds is zeroized when it is dropped.
pub struct OhttpOpener {
    inner: ChunkedResponseOpener,
}

/// The gateway's key, checked and selected out of a key-configuration envelope.
///
/// Freed with [`zcashlc_free_ohttp_key`].
#[repr(C)]
pub struct OhttpKey {
    /// The key's configuration (`SuiteKeyConfig::to_bytes`): `key_id || X25519 public key` (33
    /// bytes, as before) for the classic suite, `kem_id || key_id || public key`
    /// (`HYBRID_KEY_BYTES`) for the hybrid suite. Public data to be kept by the caller next to
    /// `not_after` and handed back to [`zcashlc_ohttp_encapsulate`].
    key: *mut u8,
    key_len: usize,
    /// The end of the envelope's validity, Unix seconds.
    not_after: u64,
    /// The network the envelope was checked for: 0 mainnet, 1 testnet.
    network: u8,
    /// The KEM id of the key's suite: `0x0020` classic, `0x0051` hybrid.
    suite: u16,
    /// Whether the envelope gave a version 2 relay weights object that was taken (or is the one
    /// held). A key fetch whose envelope gave none looks for the object alone elsewhere
    /// ([`zcashlc_ohttp_relay_weights_sources`]).
    weights_supplied: bool,
}

/// A sealed request and what opens its answer.
///
/// Freed with [`zcashlc_free_ohttp_sealed`], which frees `body` and, if `opener` is still set,
/// the opener too. A caller that takes the opener out sets the field to null first.
#[repr(C)]
pub struct OhttpSealed {
    /// The body to post to the relay as `message/ohttp-chunked-req`.
    body: *mut u8,
    body_len: usize,
    /// Opens the answer; never null on return.
    opener: *mut OhttpOpener,
    /// The KEM id of the suite the request was sealed under, which every later attempt of the
    /// same request passes to [`zcashlc_ohttp_encapsulate`] as `pinned_suite`.
    suite: u16,
}

/// What the relay's answer came to.
///
/// Freed with [`zcashlc_free_ohttp_outcome`].
///
/// `kind` is `0` for an opened response (`status`, `headers`, `trailers` and `body` are the
/// backend's), `1` for an outer `400`/`422` (`status` is the outer status): drop the cached key
/// configuration so that the next request fetches it afresh, and fail this request without
/// sending it again, since an outer status does not prove that it did not run; `2` when the
/// relay or the gateway refused (`status` is the outer status, `detail` the size of its body,
/// `<N bytes>`, or empty, never its text) and `3` for a success status not labelled
/// `message/ohttp-chunked-res` (`detail` is the media type received, a fixed one or
/// `<not a media type>`). Fields a kind does not use are null and zero.
#[repr(C)]
pub struct OhttpOutcome {
    kind: u32,
    status: u16,
    /// Header fields of an opened response, packed by `pack_fields`: for each name and value a
    /// 4-byte big-endian length and the bytes.
    headers: *mut u8,
    headers_len: usize,
    /// Trailer fields of an opened response, packed like `headers`.
    trailers: *mut u8,
    trailers_len: usize,
    body: *mut u8,
    body_len: usize,
    /// NUL-terminated, or null.
    detail: *mut c_char,
}

/// The client's own headers on its relay requests and its key-configuration cache rules, as
/// the core's profile sets them.
///
/// Freed with [`zcashlc_free_ohttp_profile_info`].
#[repr(C)]
pub struct OhttpProfileInfo {
    /// Headers of the post of a sealed request (without a trace id), packed by `pack_fields`.
    post_headers: *mut u8,
    post_headers_len: usize,
    /// Headers of the fetch of the signed key configuration (without a trace id), packed.
    key_fetch_headers: *mut u8,
    key_fetch_headers_len: usize,
    /// Seconds before `not_after` from which a cached key configuration is no longer used.
    cache_refresh_margin_secs: u64,
    /// Whether the cached key configuration is dropped before the fetch that replaces it.
    drop_before_refetch: bool,
    /// Whether the key-configuration fetch carries the trace id as the post does.
    trace_on_key_fetch: bool,
}

/// Why an OHTTP entry point refused its arguments or could not answer. The entry points hand it
/// to the boundary (`catch_panic`), which keeps its text as the thread's last error; no text
/// carries an argument's value.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum FfiError {
    /// A null pointer with a length above zero.
    NullPointer,
    /// A required output or input pointer is null.
    Null(&'static str),
    /// A text argument is not UTF-8.
    NotUtf8(&'static str),
    /// The key is neither a classic nor a hybrid gateway key.
    MalformedGatewayKey,
    /// The gateway's network does not read the version 2 envelope.
    NotVersion2,
    /// There is no DoH resolver of this index.
    NoDohResolver(u32),
    /// The lengths of the DNS parts name more bytes than the parts hold.
    PartLengthsExceed,
    /// The lengths of the DNS parts name fewer bytes than the parts hold.
    PartLengthsShort,
    /// The library was built without the device benchmarks.
    #[cfg(not(feature = "device-benchmarks"))]
    WithoutDeviceBenchmarks,
    /// The benchmark could not run.
    #[cfg(feature = "device-benchmarks")]
    Benchmark(crate::ohttp_envelope_bench::EnvelopeBenchError),
    /// The client refused a value (its own message, which names no value).
    Client(zodl_ohttp_client::Error),
}

impl std::fmt::Display for FfiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NullPointer => f.write_str("null pointer with a non-zero length"),
            Self::Null(what) => write!(f, "null {what}"),
            Self::NotUtf8(what) => write!(f, "{what} is not UTF-8"),
            Self::MalformedGatewayKey => f.write_str("malformed gateway key"),
            Self::NotVersion2 => {
                f.write_str("the gateway's network does not use the version 2 envelope")
            }
            Self::NoDohResolver(index) => write!(f, "no DoH resolver {index}"),
            Self::PartLengthsExceed => f.write_str("the part lengths exceed the parts"),
            Self::PartLengthsShort => f.write_str("the part lengths do not cover the parts"),
            #[cfg(not(feature = "device-benchmarks"))]
            Self::WithoutDeviceBenchmarks => f.write_str("built without the device benchmarks"),
            #[cfg(feature = "device-benchmarks")]
            Self::Benchmark(error) => error.fmt(f),
            Self::Client(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FfiError {}

impl From<zodl_ohttp_client::Error> for FfiError {
    fn from(error: zodl_ohttp_client::Error) -> Self {
        Self::Client(error)
    }
}

fn profile_from_id(id: u32) -> anyhow::Result<ClientProfile> {
    ClientProfile::by_id(id).ok_or_else(|| anyhow!("unknown OHTTP profile {id}"))
}

/// `len` bytes at `ptr`, or nothing when `len` is zero (the pointer may then be null).
///
/// # Safety
///
/// - When `len` is non-zero, `ptr` must be non-null and valid for reads for `len` bytes, with an
///   alignment of `1`, and the memory must not be mutated while the slice is in use.
pub(crate) unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], FfiError> {
    if len == 0 {
        Ok(&[])
    } else if ptr.is_null() {
        Err(FfiError::NullPointer)
    } else {
        Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
    }
}

/// A C string from `text`, with any interior NUL replaced.
fn c_string(text: &str) -> *mut c_char {
    CString::new(text.replace('\0', "\u{fffd}"))
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

fn as_fields(list: Vec<(&'static str, String)>) -> Vec<(Vec<u8>, Vec<u8>)> {
    list.into_iter()
        .map(|(name, value)| (name.as_bytes().to_vec(), value.into_bytes()))
        .collect()
}

/// Checks the signed key-configuration envelope `json` fetched for the gateway `host` under the
/// profile `profile` (2 for iOS), and selects the gateway's key out of it.
///
/// The network, and so the signing key, follows from `host`: the network whose gateway it is in
/// the installed configuration, its letter case ignored. A host that is not the gateway of a
/// configured network is refused. The envelope is checked for its version, network, key id,
/// validity window at `now_secs` (Unix seconds), size and signature, and refused if it repeats a
/// field name.
///
/// Returns null on failure (see the module documentation); the result is freed with
/// [`zcashlc_free_ohttp_key`].
///
/// # Safety
///
/// - `host` must be valid for reads for `host_len` bytes and `json` for `json_len` bytes, each
///   with an alignment of `1`, or null when the length is zero.
/// - The memory referenced by `host` and `json` must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_verify_key_config(
    profile: u32,
    host: *const u8,
    host_len: usize,
    json: *const u8,
    json_len: usize,
    now_secs: u64,
) -> *mut OhttpKey {
    let res = catch_panic(|| {
        let profile = profile_from_id(profile)?;
        let host = std::str::from_utf8(unsafe { bytes(host, host_len)? })
            .map_err(|_| FfiError::NotUtf8("the gateway host"))?;
        let json = unsafe { bytes(json, json_len)? };

        // One configuration for both steps: the host's network and that network's signing key.
        // The epoch is read first: a key verified under a configuration replaced meanwhile is
        // returned but not registered (its floor may be that of the configuration before).
        let epoch = ohttp_pq::config_epoch();
        let networks = installed_networks();
        let network = profile
            .network_rule
            .network_for(&networks, &lookup_host(host))?;
        let (config, floor, not_after, weights_supplied) =
            match ohttp_pq::envelope_v2_with_state(network) {
                // A network that requires the version 2 envelope accepts only that one.
                Some((verifier, state)) => {
                    let key = ohttp_pq::accept_envelope_v2(
                        &verifier,
                        &state,
                        json,
                        now_secs,
                        &profile.key_selection,
                        networks.get(network),
                    )?;
                    (key.config, key.floor, key.not_after, key.weights_supplied)
                }
                None => {
                    let signed = verify_signed_config(
                        &networks,
                        json,
                        network,
                        now_secs,
                        &profile.signed_config,
                    )?;
                    // A document without a hybrid entry is read exactly as
                    // `KeyConfig::select_with` reads it.
                    let floor = networks
                        .get(network)
                        .map_or(PqFloor::None, |c| c.pq_floor())
                        .max(ohttp_pq::pq_floor(network));
                    let config =
                        ohttp_pq::select_key(&signed.document, &profile.key_selection, floor)?;
                    (
                        config,
                        floor,
                        signed.not_after,
                        ohttp_pq::WeightsObject::NotSupplied,
                    )
                }
            };
        ohttp_pq::register_key_at(epoch, network, &config, floor);
        let (key, key_len) = ptr_from_vec(config.to_bytes());

        Ok(Box::into_raw(Box::new(OhttpKey {
            key,
            key_len,
            not_after,
            network: match network {
                Network::Mainnet => 0,
                Network::Testnet => 1,
            },
            suite: ohttp_pq::suite_code(config.suite()),
            // A plain flag across the C boundary.
            weights_supplied: weights_supplied == ohttp_pq::WeightsObject::Supplied,
        })))
    });
    unwrap_exc_or_null(res)
}

/// Frees an [`OhttpKey`].
///
/// # Safety
///
/// - `ptr` must be null or a pointer returned by [`zcashlc_ohttp_verify_key_config`] that has
///   not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_free_ohttp_key(ptr: *mut OhttpKey) {
    if !ptr.is_null() {
        let key = unsafe { Box::from_raw(ptr) };
        free_ptr_from_vec(key.key, key.key_len);
    }
}

/// Encodes a request as Binary HTTP and seals it to the gateway key `key`, with a fresh
/// ephemeral key: call it again for every attempt, a retry included. `pinned_suite` is the
/// `suite` the request's first attempt returned (0 for the first): a later attempt is never sealed
/// under another suite, nor under a suite below the floor of the key's network. `network` is the
/// network the key was verified for (`OhttpKey::network`: 0 mainnet, 1 testnet; any other value:
/// not named): a key that is no longer its network's registered one is then held to that
/// network's floor, not to the strictest one (`ohttp_pq::floor_for`).
///
/// A classic key (33 bytes) is sealed exactly as before. A hybrid key is sealed with a context
/// prepared ahead by the sender-context pool when one is ready, else inline.
///
/// `headers` holds the request's header fields packed by `pack_fields` (for each name and value a
/// 4-byte big-endian length and the bytes); names are lower-cased by the profile. The text
/// arguments are bytes: the caller decides how its strings become bytes.
///
/// Returns null on failure, including a sealed request above the profile's limit (10 MiB); the
/// result is freed with [`zcashlc_free_ohttp_sealed`].
///
/// # Safety
///
/// - `key` must be non-null and valid for reads for `key_len` bytes (`OhttpKey::key`).
/// - Each `(pointer, length)` pair must be valid for reads for its length, with an alignment of
///   `1`, or null when the length is zero.
/// - The memory referenced by these pointers must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zcashlc_ohttp_encapsulate(
    profile: u32,
    key: *const u8,
    key_len: usize,
    method: *const u8,
    method_len: usize,
    scheme: *const u8,
    scheme_len: usize,
    authority: *const u8,
    authority_len: usize,
    path: *const u8,
    path_len: usize,
    headers: *const u8,
    headers_len: usize,
    body: *const u8,
    body_len: usize,
    pinned_suite: u16,
    network: u8,
) -> *mut OhttpSealed {
    let res = catch_panic(|| {
        let profile = profile_from_id(profile)?;
        if key.is_null() {
            return Err(anyhow!("missing gateway key"));
        }
        let key = unsafe { bytes(key, key_len)? };
        let config = SuiteKeyConfig::from_bytes(key).ok_or(FfiError::MalformedGatewayKey)?;
        let mut pin = ohttp_pq::pin_from_code(pinned_suite)?;
        // The network the key was verified for, when the caller names it (0 mainnet, 1 testnet;
        // anything else: not named).
        let network = match network {
            0 => Some(Network::Mainnet),
            1 => Some(Network::Testnet),
            _ => None,
        };
        let floor = ohttp_pq::floor_for(&config, network);

        let request = BhttpRequest {
            method: unsafe { bytes(method, method_len)? }.to_vec(),
            scheme: unsafe { bytes(scheme, scheme_len)? }.to_vec(),
            authority: unsafe { bytes(authority, authority_len)? }.to_ascii_lowercase(),
            path: unsafe { bytes(path, path_len)? }.to_vec(),
            headers: unpack_fields(unsafe { bytes(headers, headers_len)? })?,
            body: unsafe { bytes(body, body_len)? }.to_vec(),
        };

        let (sealed_body, response_opener) = match &config {
            SuiteKeyConfig::X25519(_) => {
                ohttp_pq::admit_classic(floor, &mut pin)?;
                let key = KeyConfig::from_bytes(key).ok_or(FfiError::MalformedGatewayKey)?;
                // Encode the request as Binary HTTP
                let encoded_request = encode_bhttp_request(&request, &profile.encode)?;
                // Encapsulate as chunked OHTTP
                encapsulate_chunked_request(&key, &encoded_request)?
            }
            _ => {
                let encoded_request =
                    encode_bhttp_request_for_suite(&request, &profile.encode, config.suite())?;
                // Refused before the HPKE work when the plaintext alone is over the cap (the
                // sealed body is longer still); the sealed length is checked below.
                check_size(
                    encoded_request.len(),
                    profile.limits.max_sealed_request_bytes,
                )?;
                ohttp_pq::seal(&config, floor, &mut pin, &encoded_request)?
            }
        };

        // The gateway and the relay answer 413 above the cap. Check the sealed length after
        // encapsulation, not the BHTTP length before it.
        check_size(sealed_body.len(), profile.limits.max_sealed_request_bytes)?;
        let (body, body_len) = ptr_from_vec(sealed_body);
        let opener = Box::into_raw(Box::new(OhttpOpener {
            inner: response_opener,
        }));

        Ok(Box::into_raw(Box::new(OhttpSealed {
            body,
            body_len,
            opener,
            suite: ohttp_pq::suite_code(config.suite()),
        })))
    });
    unwrap_exc_or_null(res)
}

/// Frees an [`OhttpSealed`], its `body` and, if the field is still set, its `opener`.
///
/// # Safety
///
/// - `ptr` must be null or a pointer returned by [`zcashlc_ohttp_encapsulate`] that has not been
///   freed.
/// - A non-null `opener` field must not have been passed to [`zcashlc_ohttp_complete`] or
///   [`zcashlc_ohttp_opener_free`]: the caller that does so sets the field to null first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_free_ohttp_sealed(ptr: *mut OhttpSealed) {
    if !ptr.is_null() {
        let sealed = unsafe { Box::from_raw(ptr) };
        free_ptr_from_vec(sealed.body, sealed.body_len);
        if !sealed.opener.is_null() {
            drop(unsafe { Box::from_raw(sealed.opener) });
        }
    }
}

/// What follows the post of a sealed request: classifies the relay's answer and, for a sealed
/// one, opens it and decodes the Binary HTTP response.
///
/// `outer_status` and `content_type` (NUL-terminated UTF-8, or null) are those of the relay's
/// answer and `body` is its whole body. `attempt` is 0: a request is never posted again after an
/// outcome of kind `1` (1 classifies a `400`/`422` as refused, for a caller that still did).
///
/// **Consumes `opener` in every case**, errors included: it must not be used or freed again.
///
/// Returns null on failure (a sealed answer that is too large, does not open, or is not a
/// response); the result is freed with [`zcashlc_free_ohttp_outcome`].
///
/// # Safety
///
/// - `opener` must be a pointer returned in [`OhttpSealed::opener`] by
///   [`zcashlc_ohttp_encapsulate`] that has not been completed or freed.
/// - `content_type` must be null or a NUL-terminated string.
/// - `body` must be valid for reads for `body_len` bytes, with an alignment of `1`, or null when
///   `body_len` is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_complete(
    profile: u32,
    opener: *mut OhttpOpener,
    outer_status: u16,
    content_type: *const c_char,
    body: *const u8,
    body_len: usize,
    attempt: u32,
) -> *mut OhttpOutcome {
    // SAFETY: the pointer is the only state the closure reads. A panic leaves nothing to observe
    // through it: the opener is taken out of its box before anything else can fail, and is
    // dropped (and zeroized) with the closure's frame on every path.
    reset_decode_outcome();
    let opener = AssertUnwindSafe(opener);

    let res = catch_panic(|| {
        let opener = *opener;
        if opener.is_null() {
            return Err(anyhow!("missing OHTTP opener"));
        }
        let OhttpOpener { inner } = *unsafe { Box::from_raw(opener) };
        let profile = profile_from_id(profile)?;
        let content_type = if content_type.is_null() {
            None
        } else {
            Some(
                unsafe { CStr::from_ptr(content_type) }
                    .to_str()
                    .map_err(|_| FfiError::NotUtf8("the content type"))?,
            )
        };

        // Classify the outer response under the profile's policy
        let sealed = unsafe { bytes(body, body_len)? };
        let outer_response = OuterResponse {
            status: outer_status,
            content_type,
            body: sealed,
        };
        let outer_outcome = classify_outer_response(&profile.outer, &outer_response, attempt);

        // Process based on classification
        let outcome = match outer_outcome {
            OuterOutcome::Sealed => {
                // Decode the chunked response
                let mut decoder = OhttpStreamDecoder::new(inner.decoder());
                let mut events = decoder.push(sealed).map_err(classified_decode)?;
                events.extend(decoder.finish().map_err(classified_decode)?);

                // Collect events into BhttpResponse
                let mut status = None;
                let mut headers = Vec::new();
                let mut body = Vec::new();
                let mut trailers = Vec::new();
                for event in events {
                    match event {
                        ResponseEvent::Head {
                            status: s,
                            headers: h,
                        } => {
                            status = Some(s);
                            headers = h
                                .into_iter()
                                .map(|(n, v)| (n.into_bytes(), v.into_bytes()))
                                .collect();
                        }
                        ResponseEvent::Data(d) => body.extend_from_slice(&d),
                        ResponseEvent::Trailers(t) => {
                            trailers = t
                                .into_iter()
                                .map(|(n, v)| (n.into_bytes(), v.into_bytes()))
                                .collect();
                        }
                        ResponseEvent::End => {}
                    }
                }
                let bhttp_response = BhttpResponse {
                    informational: vec![],
                    status: status.ok_or_else(|| anyhow!("no status in response"))?,
                    headers,
                    trailers,
                    body,
                };
                outcome_from_response(bhttp_response)?
            }
            OuterOutcome::RefetchKeyConfig => {
                let outcome = OhttpOutcome {
                    kind: OUTCOME_REFETCH_KEY,
                    status: outer_status,
                    headers: ptr::null_mut(),
                    headers_len: 0,
                    trailers: ptr::null_mut(),
                    trailers_len: 0,
                    body: ptr::null_mut(),
                    body_len: 0,
                    detail: ptr::null_mut(),
                };
                outcome
            }
            OuterOutcome::Refused { status, detail } => {
                let outcome = OhttpOutcome {
                    kind: OUTCOME_REFUSED,
                    status,
                    headers: ptr::null_mut(),
                    headers_len: 0,
                    trailers: ptr::null_mut(),
                    trailers_len: 0,
                    body: ptr::null_mut(),
                    body_len: 0,
                    detail: c_string(&detail),
                };
                outcome
            }
            OuterOutcome::WrongMediaType { content_type } => {
                let outcome = OhttpOutcome {
                    kind: OUTCOME_WRONG_MEDIA_TYPE,
                    status: 0,
                    headers: ptr::null_mut(),
                    headers_len: 0,
                    trailers: ptr::null_mut(),
                    trailers_len: 0,
                    body: ptr::null_mut(),
                    body_len: 0,
                    detail: c_string(&content_type),
                };
                outcome
            }
        };

        Ok(Box::into_raw(Box::new(outcome)))
    });
    unwrap_exc_or_null(res)
}

fn outcome_from_response(response: BhttpResponse) -> anyhow::Result<OhttpOutcome> {
    let (headers, headers_len) = ptr_from_vec(pack_fields(&response.headers)?);
    let (trailers, trailers_len) = ptr_from_vec(pack_fields(&response.trailers)?);
    let (body, body_len) = ptr_from_vec(response.body);
    Ok(OhttpOutcome {
        kind: OUTCOME_RESPONSE,
        status: response.status,
        headers,
        headers_len,
        trailers,
        trailers_len,
        body,
        body_len,
        detail: ptr::null_mut(),
    })
}

/// Frees an [`OhttpOutcome`] and everything it owns.
///
/// # Safety
///
/// - `ptr` must be null or a pointer returned by [`zcashlc_ohttp_complete`] that has not been
///   freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_free_ohttp_outcome(ptr: *mut OhttpOutcome) {
    if !ptr.is_null() {
        let outcome = unsafe { Box::from_raw(ptr) };
        free_ptr_from_vec(outcome.headers, outcome.headers_len);
        free_ptr_from_vec(outcome.trailers, outcome.trailers_len);
        free_ptr_from_vec(outcome.body, outcome.body_len);
        unsafe { zcashlc_string_free(outcome.detail) };
    }
}

/// Releases an [`OhttpOpener`] whose post failed, so that [`zcashlc_ohttp_complete`] was never
/// called for it. A completed opener is already consumed and must not be passed here.
///
/// # Safety
///
/// - `ptr` must be null or a pointer returned in [`OhttpSealed::opener`] by
///   [`zcashlc_ohttp_encapsulate`] that has not been completed or freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_opener_free(ptr: *mut OhttpOpener) {
    if !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr) });
    }
}

/// Decodes the sealed response to one request as it arrives.
///
/// Obtained from [`zcashlc_ohttp_stream_decoder`] and freed with
/// [`zcashlc_ohttp_stream_decoder_free`]. The secret it holds is zeroized when it is dropped.
pub struct OhttpStreamDecoder {
    inner: ChunkedResponseDecoder,
    framing: ResponseFraming,
    outcome: FfiOhttpDecodeOutcome,
    grpc_status: i32,
    grpc_response: bool,
}

/// Only locates wire chunk boundaries. The existing decoder owns all validation,
/// authentication and Binary HTTP parsing; no additional response buffer is retained.
struct ResponseFraming {
    phase: u8,
    remaining: u64,
    length: u64,
}

impl Default for ResponseFraming {
    fn default() -> Self {
        Self {
            phase: 0,
            remaining: 16,
            length: 0,
        }
    }
}

impl ResponseFraming {
    fn span(&mut self, input: &[u8]) -> usize {
        match self.phase {
            0 | 2 => {
                let count = self.remaining.min(input.len() as u64) as usize;
                self.remaining -= count as u64;
                if self.remaining == 0 {
                    self.phase = 1;
                }
                count
            }
            1 => {
                let count;
                if self.remaining == 0 {
                    self.remaining = (1u64 << (input[0] >> 6)) - 1;
                    self.length = u64::from(input[0] & 63);
                    count = 1;
                } else {
                    count = self.remaining.min(input.len() as u64) as usize;
                    for byte in &input[..count] {
                        self.length = (self.length << 8) | u64::from(*byte);
                    }
                    self.remaining -= count as u64;
                }
                if self.remaining == 0 {
                    self.phase = if self.length == 0 { 3 } else { 2 };
                    self.remaining = self.length;
                }
                count
            }
            _ => input.len(),
        }
    }
}

impl OhttpStreamDecoder {
    fn new(inner: ChunkedResponseDecoder) -> Self {
        Self {
            inner,
            framing: ResponseFraming::default(),
            outcome: FfiOhttpDecodeOutcome::default(),
            grpc_status: -1,
            grpc_response: false,
        }
    }

    fn publish(&self) {
        LAST_DECODE_OUTCOME.set(self.outcome);
        LAST_GRPC_STATUS.set(self.grpc_status);
    }

    fn remember(&mut self, events: &[ResponseEvent]) {
        fn grpc_status(fields: &[(String, String)]) -> Option<i32> {
            fields
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("grpc-status"))
                .map(|(_, value)| {
                    (0..=16)
                        .find(|status| value == &status.to_string())
                        .unwrap_or(-1)
                })
        }
        for event in events {
            match event {
                ResponseEvent::Head { status, headers } => {
                    self.outcome.http_status = *status;
                    self.outcome.retry_not_before_ns = crate::retry_not_before_ns(
                        *status,
                        headers
                            .iter()
                            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
                            .map(|(_, value)| value.as_str()),
                        slipstream_core::transport_health::monotonic_time_nanoseconds(),
                    );
                    self.grpc_response = *status == 200
                        && headers.iter().any(|(name, value)| {
                            let media = value
                                .split(';')
                                .next()
                                .unwrap_or("")
                                .trim()
                                .to_ascii_lowercase();
                            name.eq_ignore_ascii_case("content-type")
                                && (media == "application/grpc"
                                    || media.starts_with("application/grpc+"))
                        });
                    self.grpc_status = if self.grpc_response {
                        grpc_status(headers).unwrap_or(-1)
                    } else {
                        -1
                    };
                }
                ResponseEvent::Trailers(trailers) if self.grpc_response => {
                    if let Some(status) = grpc_status(trailers) {
                        self.grpc_status = status;
                    }
                }
                _ => {}
            }
        }
        self.publish();
    }

    fn push(&mut self, mut input: &[u8]) -> Result<Vec<ResponseEvent>, zodl_ohttp_client::Error> {
        self.publish();
        let mut events = Vec::new();
        while !input.is_empty() {
            let count = self.framing.span(input);
            let decoded = self.inner.push(&input[..count])?;
            self.remember(&decoded);
            events.extend(decoded);
            input = &input[count..];
        }
        Ok(events)
    }

    fn finish(&mut self) -> Result<Vec<ResponseEvent>, zodl_ohttp_client::Error> {
        self.publish();
        let events = self.inner.finish()?;
        self.remember(&events);
        Ok(events)
    }
}

/// What the bytes given to [`zcashlc_ohttp_stream_push`] or [`zcashlc_ohttp_stream_finish`]
/// decoded to.
///
/// Freed with [`zcashlc_free_ohttp_stream_events`].
///
/// `status` is non-zero when the response head was decoded in this call, with `headers` its
/// header fields packed by `pack_fields`. `body` is the body bytes decoded in this call, in
/// order. `has_trailers` is set when the trailer section was decoded, `trailers` packed like
/// `headers`. `end` is set by [`zcashlc_ohttp_stream_finish`] once the response is complete and
/// authenticated.
#[repr(C)]
pub struct OhttpStreamEvents {
    status: u16,
    headers: *mut u8,
    headers_len: usize,
    body: *mut u8,
    body_len: usize,
    has_trailers: bool,
    trailers: *mut u8,
    trailers_len: usize,
    end: bool,
}

fn stream_events(events: Vec<ResponseEvent>) -> anyhow::Result<*mut OhttpStreamEvents> {
    let mut status = 0;
    let mut headers = Vec::new();
    let mut body = Vec::new();
    let mut trailers = None;
    let mut end = false;
    for event in events {
        match event {
            ResponseEvent::Head {
                status: s,
                headers: h,
            } => {
                status = s;
                headers = h
                    .into_iter()
                    .map(|(n, v)| (n.into_bytes(), v.into_bytes()))
                    .collect();
            }
            ResponseEvent::Data(d) => body.extend_from_slice(&d),
            ResponseEvent::Trailers(t) => {
                trailers = Some(
                    t.into_iter()
                        .map(|(n, v)| (n.into_bytes(), v.into_bytes()))
                        .collect::<Vec<_>>(),
                );
            }
            ResponseEvent::End => end = true,
        }
    }
    // Everything fallible happens while the buffers are still owned: an error here frees them.
    let headers = (status != 0).then(|| pack_fields(&headers)).transpose()?;
    let has_trailers = trailers.is_some();
    let trailers = trailers.map(|t| pack_fields(&t)).transpose()?;
    let (headers, headers_len) = headers.map_or((ptr::null_mut(), 0), ptr_from_vec);
    let (body, body_len) = ptr_from_vec(body);
    let (trailers, trailers_len) = trailers.map_or((ptr::null_mut(), 0), ptr_from_vec);
    Ok(Box::into_raw(Box::new(OhttpStreamEvents {
        status,
        headers,
        headers_len,
        body,
        body_len,
        has_trailers,
        trailers,
        trailers_len,
        end,
    })))
}

/// Whether the relay's answer with `outer_status` and `content_type` (NUL-terminated UTF-8, or
/// null) is a sealed response under the profile's rule, which a reader of the answer as it
/// arrives must know before its body: 1 when it is, 0 when it is not (the whole body then goes
/// to [`zcashlc_ohttp_complete`], which tells a refusal from a key refetch), -1 on failure.
///
/// # Safety
///
/// - `content_type` must be null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_answer_is_sealed(
    profile: u32,
    outer_status: u16,
    content_type: *const c_char,
    attempt: u32,
) -> i32 {
    let res = catch_panic(|| {
        let profile = profile_from_id(profile)?;
        let content_type = if content_type.is_null() {
            None
        } else {
            Some(
                unsafe { CStr::from_ptr(content_type) }
                    .to_str()
                    .map_err(|_| FfiError::NotUtf8("the content type"))?,
            )
        };
        let outer_response = OuterResponse {
            status: outer_status,
            content_type,
            body: &[],
        };
        let sealed = matches!(
            classify_outer_response(&profile.outer, &outer_response, attempt),
            OuterOutcome::Sealed
        );
        Ok(i32::from(sealed))
    });
    unwrap_exc_or(res, -1)
}

/// Turns `opener` into a decoder of the sealed response as it arrives.
///
/// **Consumes `opener` in every case**, errors included: it must not be used or freed again.
///
/// Returns null on failure; the result is freed with [`zcashlc_ohttp_stream_decoder_free`].
///
/// # Safety
///
/// - `opener` must be a pointer returned in [`OhttpSealed::opener`] by
///   [`zcashlc_ohttp_encapsulate`] that has not been completed or freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_stream_decoder(
    opener: *mut OhttpOpener,
) -> *mut OhttpStreamDecoder {
    // SAFETY: as in `zcashlc_ohttp_complete`, the opener is taken out of its box before anything
    // else can fail.
    let opener = AssertUnwindSafe(opener);

    let res = catch_panic(|| {
        let opener = *opener;
        if opener.is_null() {
            return Err(anyhow!("missing OHTTP opener"));
        }
        let OhttpOpener { inner } = *unsafe { Box::from_raw(opener) };
        Ok(Box::into_raw(Box::new(OhttpStreamDecoder::new(
            inner.decoder(),
        ))))
    });
    unwrap_exc_or_null(res)
}

/// Feeds the next `bytes_len` bytes of the relay's sealed answer to `decoder` and returns what
/// they completed.
///
/// Returns null on failure (a chunk that does not open, or a malformed message); the decoder
/// must then only be freed. The result is freed with [`zcashlc_free_ohttp_stream_events`].
///
/// # Safety
///
/// - `decoder` must be a pointer returned by [`zcashlc_ohttp_stream_decoder`] that has not been
///   freed, and must not be passed to two calls at the same time.
/// - `bytes` must be valid for reads for `bytes_len` bytes, with an alignment of `1`, or null
///   when `bytes_len` is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_stream_push(
    decoder: *mut OhttpStreamDecoder,
    bytes_ptr: *const u8,
    bytes_len: usize,
) -> *mut OhttpStreamEvents {
    reset_decode_outcome();
    let decoder = AssertUnwindSafe(decoder);

    let res = catch_panic(|| {
        let decoder =
            unsafe { decoder.as_mut() }.ok_or_else(|| anyhow!("missing OHTTP stream decoder"))?;
        let input = unsafe { bytes(bytes_ptr, bytes_len)? };
        stream_events(decoder.push(input).map_err(classified_decode)?)
    });
    unwrap_exc_or_null(res)
}

/// Tells `decoder` the relay's answer has ended: opens the final chunk and checks that the
/// message is complete. Fails when the answer ended before its final chunk (the exchange broke
/// off), when the final chunk does not open and when the message is cut short.
///
/// Returns null on failure; the result is freed with [`zcashlc_free_ohttp_stream_events`].
///
/// # Safety
///
/// - `decoder` must be a pointer returned by [`zcashlc_ohttp_stream_decoder`] that has not been
///   freed, and must not be passed to two calls at the same time.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_stream_finish(
    decoder: *mut OhttpStreamDecoder,
) -> *mut OhttpStreamEvents {
    reset_decode_outcome();
    let decoder = AssertUnwindSafe(decoder);

    let res = catch_panic(|| {
        let decoder =
            unsafe { decoder.as_mut() }.ok_or_else(|| anyhow!("missing OHTTP stream decoder"))?;
        stream_events(decoder.finish().map_err(classified_decode)?)
    });
    unwrap_exc_or_null(res)
}

/// Frees an [`OhttpStreamEvents`] and everything it owns.
///
/// # Safety
///
/// - `ptr` must be null or a pointer returned by [`zcashlc_ohttp_stream_push`] or
///   [`zcashlc_ohttp_stream_finish`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_free_ohttp_stream_events(ptr: *mut OhttpStreamEvents) {
    if !ptr.is_null() {
        let events = unsafe { Box::from_raw(ptr) };
        free_ptr_from_vec(events.headers, events.headers_len);
        free_ptr_from_vec(events.body, events.body_len);
        free_ptr_from_vec(events.trailers, events.trailers_len);
    }
}

/// Frees an [`OhttpStreamDecoder`], finished or not.
///
/// # Safety
///
/// - `ptr` must be null or a pointer returned by [`zcashlc_ohttp_stream_decoder`] that has not
///   been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_stream_decoder_free(ptr: *mut OhttpStreamDecoder) {
    if !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr) });
    }
}

/// The URL of the signed key configuration of the relay at `relay_url`, under the profile's rule.
///
/// Returns null on failure; the string is freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `relay_url` must be valid for reads for `relay_url_len` bytes, with an alignment of `1`, or
///   null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_signed_config_url(
    profile: u32,
    relay_url: *const u8,
    relay_url_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let profile = profile_from_id(profile)?;
        let relay_url = std::str::from_utf8(unsafe { bytes(relay_url, relay_url_len)? })
            .map_err(|_| FfiError::NotUtf8("the relay URL"))?;
        let url = signed_config_url(relay_url, profile.signed_config_url)?;
        Ok(CString::new(url)?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// The URL the key configuration of the gateway `host` is fetched from through the relay at
/// `relay_url`: [`zcashlc_ohttp_signed_config_url`]'s, with the version 2 segment added
/// (`/ohttp-configs/signed/v2`) when the gateway's network requires the version 2 envelope.
///
/// A host that is not a configured gateway gets the version 1 URL (its envelope is refused when it
/// is verified). Returns null on failure (an unknown profile, a relay URL it cannot derive a URL
/// from); the string is freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `host` and `relay_url` must be valid for reads for their lengths, with an alignment of `1`,
///   or null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_key_config_url(
    profile: u32,
    host: *const u8,
    host_len: usize,
    relay_url: *const u8,
    relay_url_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let profile = profile_from_id(profile)?;
        let host = std::str::from_utf8(unsafe { bytes(host, host_len)? })
            .map_err(|_| FfiError::NotUtf8("the gateway host"))?;
        let relay_url = std::str::from_utf8(unsafe { bytes(relay_url, relay_url_len)? })
            .map_err(|_| FfiError::NotUtf8("the relay URL"))?;
        let networks = installed_networks();
        let mut url = signed_config_url(relay_url, profile.signed_config_url)?;
        // A host that is no configured gateway keeps the version 1 URL: its envelope is refused
        // when it is verified, as before.
        let v2 = profile
            .network_rule
            .network_for(&networks, &lookup_host(host))
            .ok()
            .and_then(ohttp_pq::envelope_v2)
            .is_some();
        if v2 {
            url = envelope_v2_url(&url)?;
        }
        Ok(CString::new(url)?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// The `Accept` value of the key configuration fetch of the gateway `host` when it is not the
/// profile's (`application/octet-stream`, the version 2 envelope's, for a network that requires
/// it), or null (no error) when the profile's applies. Freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `host` must be valid for reads for `host_len` bytes, with an alignment of `1`, or null when
///   `host_len` is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_key_fetch_accept(
    host: *const u8,
    host_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let host = std::str::from_utf8(unsafe { bytes(host, host_len)? })
            .map_err(|_| FfiError::NotUtf8("the gateway host"))?;
        let networks = installed_networks();
        let v2 = NetworkRule::KnownHosts
            .network_for(&networks, &lookup_host(host))
            .ok()
            .and_then(ohttp_pq::envelope_v2)
            .is_some();
        if v2 {
            Ok(CString::new(zodl_ohttp_client::ENVELOPE_V2_MEDIA_TYPE)?.into_raw())
        } else {
            Ok(ptr::null_mut())
        }
    });
    unwrap_exc_or_null(res)
}

/// The post-quantum settings of one network, as text (UTF-8; length 0: not set), with the field
/// names of the app configuration: the version 2 envelope's key pair `signing_pubkey_v2_ed25519`
/// (`ed25519:<generation>:<64 hex>`) and `signing_pubkey_pq`
/// (`slh-dsa-sha2-256s:<generation>:<128 hex>`), optionally its successor pair
/// (`..._next`), the lowest signing generation the release accepts, the release's floor
/// `pq_floor` (`none` or `pq1`) and the relay weights ML-DSA-87 key `relay_weights_pubkey_pq`
/// (`ml-dsa-87:<generation>:<5184 hex>`: version 2 relay weights for a network with the version 2
/// envelope on; malformed, it is logged and left out).
#[repr(C)]
pub struct FfiOhttpEnvelopeV2Config {
    pub signing_pubkey_v2_ed25519: *const u8,
    pub signing_pubkey_v2_ed25519_len: usize,
    pub signing_pubkey_pq: *const u8,
    pub signing_pubkey_pq_len: usize,
    pub signing_pubkey_v2_ed25519_next: *const u8,
    pub signing_pubkey_v2_ed25519_next_len: usize,
    pub signing_pubkey_pq_next: *const u8,
    pub signing_pubkey_pq_next_len: usize,
    pub min_signing_generation: u64,
    pub pq_floor: *const u8,
    pub pq_floor_len: usize,
    pub relay_weights_pubkey_pq: *const u8,
    pub relay_weights_pubkey_pq_len: usize,
}

/// Installs the networks' post-quantum settings: null for a network means the defaults (the
/// version 1 envelope, no floor). A network whose settings carry version 2 keys requires the
/// version 2 envelope, its anti-rollback state in the app-private directory `state_dir` (an
/// absolute path, created if missing); version 2 keys with `state_dir` null are refused, as are
/// `min_signing_generation` without the key pair or above its generations and `pq1` without the
/// version 2 envelope. A network whose version 2 setting changes forgets its gateway key, so that
/// its next request fetches the key afresh. With the version 2 envelope on, a network's
/// `relay_weights_pubkey_pq` turns version 2 relay weights on, their state in
/// `ohttp-relay-weights-v2-<network>.bin` in `state_dir`.
///
/// Returns `true` once the settings are in force; on `false` nothing changed and the thread's
/// last error names the field and the rule broken, never a value.
///
/// # Safety
///
/// - `state_dir` must be valid for reads for `state_dir_len` bytes (UTF-8), or null.
/// - `mainnet` and `testnet` must each be null or point to an [`FfiOhttpEnvelopeV2Config`] valid
///   for reads for the duration of the call, each of whose `(pointer, length)` pairs is valid for
///   reads for its length or has a length of zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_configure_envelope_v2(
    state_dir: *const u8,
    state_dir_len: usize,
    mainnet: *const FfiOhttpEnvelopeV2Config,
    testnet: *const FfiOhttpEnvelopeV2Config,
) -> bool {
    let res = catch_panic(|| {
        let state_dir = if state_dir.is_null() {
            None
        } else {
            Some(std::path::PathBuf::from(
                std::str::from_utf8(unsafe { bytes(state_dir, state_dir_len)? })
                    .map_err(|_| FfiError::NotUtf8("the state directory"))?,
            ))
        };
        let text = |ptr: *const u8, len: usize, field: &'static str| -> Result<String, FfiError> {
            Ok(std::str::from_utf8(unsafe { bytes(ptr, len)? })
                .map_err(|_| FfiError::NotUtf8(field))?
                .to_owned())
        };
        let values = |config: *const FfiOhttpEnvelopeV2Config| -> Result<_, FfiError> {
            let Some(c) = (unsafe { config.as_ref() }) else {
                return Ok(None);
            };
            Ok(Some(ohttp_pq::EnvelopeV2Values::from_config(
                &text(
                    c.signing_pubkey_v2_ed25519,
                    c.signing_pubkey_v2_ed25519_len,
                    "signing_pubkey_v2_ed25519",
                )?,
                &text(
                    c.signing_pubkey_pq,
                    c.signing_pubkey_pq_len,
                    "signing_pubkey_pq",
                )?,
                &text(
                    c.signing_pubkey_v2_ed25519_next,
                    c.signing_pubkey_v2_ed25519_next_len,
                    "signing_pubkey_v2_ed25519_next",
                )?,
                &text(
                    c.signing_pubkey_pq_next,
                    c.signing_pubkey_pq_next_len,
                    "signing_pubkey_pq_next",
                )?,
                c.min_signing_generation,
                &text(c.pq_floor, c.pq_floor_len, "pq_floor")?,
                &text(
                    c.relay_weights_pubkey_pq,
                    c.relay_weights_pubkey_pq_len,
                    "relay_weights_pubkey_pq",
                )?,
            )?))
        };
        let mainnet = values(mainnet)?;
        let testnet = values(testnet)?;
        ohttp_pq::configure_envelope_v2(
            &crate::ohttp_state_files::SystemStateFiles,
            state_dir.as_deref(),
            mainnet.as_ref(),
            testnet.as_ref(),
        )?;
        Ok(true)
    });
    unwrap_exc_or(res, false)
}

/// Marks the version 2 settings in force as accepted and hands the Slipstream engine the verifier
/// of every network that has one the engine does not have yet (the same verifier: one budget and
/// one anti-rollback state per network). Call it once the whole OHTTP configuration is accepted
/// (after `zcashlc_ohttp_configure` succeeded, and after settings are restored when it failed):
/// until then settings from [`zcashlc_ohttp_configure_envelope_v2`] never reach the engine. Before
/// every engine use (a sync start, the anchor lookup, a voting session) the library hands over
/// accepted settings the engine does not have yet (a failed hand-off retried, failing closed). From then on any other post-quantum settings for a
/// handed network are refused until the app restarts: the engine keeps the verifier it got. Engine
/// clients created afterwards read the version 2 envelope; a running sync session keeps its setup.
///
/// Returns `true` once the engine has every verifier; on `false` the thread's last error says
/// why.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_envelope_v2_hand_off() -> bool {
    let res = catch_panic(|| {
        ohttp_pq::hand_off_to_engine(crate::ohttp_engine::engine(), ohttp_pq::HandOff::Commit)?;
        Ok(true)
    });
    unwrap_exc_or(res, false)
}

/// What the network's version 2 anti-rollback state is now, which this library and the
/// Slipstream engine share (one verifier per network), as one of the codes of `ohttp_pq`:
/// `ENVELOPE_V2_STATE_OFF` (0) the network does not read the version 2 envelope,
/// `ENVELOPE_V2_STATE_READABLE` (1) the state reads (or nothing is stored yet),
/// `ENVELOPE_V2_STATE_UNREADABLE` (2) the stored state cannot be read,
/// `ENVELOPE_V2_STATE_OTHER_NETWORK` (3) the file holds the other network's state,
/// `ENVELOPE_V2_STATE_STORAGE_FAILING` (4) the storage fails (the file cannot be opened or read:
/// data protection before the first unlock, a full disk). Only an unreadable state is repaired
/// by [`zcashlc_ohttp_envelope_v2_state_reset`]; a misplaced file and a failing storage are not.
///
/// A failure of this state ends every key fetch of the network, the engine's included: the
/// library's own requests report it with an error whose text begins with
/// "version 2 envelope state", the engine's sync pass fails (its state `Error`). Reads the state
/// file; never on the main thread. `ENVELOPE_V2_STATE_INTERNAL_FAILURE` (-1) when the check
/// itself fails.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_envelope_v2_state_status(is_testnet: bool) -> i32 {
    std::panic::catch_unwind(|| {
        // A clock before 1970 reads as 0: a recorded write failure then counts as recent.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        ohttp_pq::envelope_v2_state_status(network_of(is_testnet), now).code()
    })
    .unwrap_or(ohttp_pq::ENVELOPE_V2_STATE_INTERNAL_FAILURE)
}

/// Repairs the network's version 2 anti-rollback state when it cannot be read (`ENVELOPE_V2_STATE_UNREADABLE` of
/// [`zcashlc_ohttp_envelope_v2_state_status`]): removes its state file, under the lock its
/// writers take and only if it still cannot be read then. Until the next envelope is accepted
/// the release's floors and keys apply alone, without the protection the stored state gave
/// against an older envelope. The network then fetches its key configuration afresh, in this
/// library and in the engine (a sync session already running keeps its own failure until it
/// restarts).
///
/// Returns `true` once removed. On `false` nothing changed and the thread's last error says why:
/// the network does not read the version 2 envelope, the state reads, or its storage fails.
/// Removing the state on purpose is the app's decision (a damaged file), never automatic.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_envelope_v2_state_reset(is_testnet: bool) -> bool {
    let res = catch_panic(|| {
        ohttp_pq::reset_envelope_v2_state(
            &crate::ohttp_state_files::SystemStateFiles,
            crate::ohttp_engine::engine(),
            network_of(is_testnet),
        )?;
        Ok(true)
    });
    unwrap_exc_or(res, false)
}

/// The network of the `is_testnet` flag of the FFI.
fn network_of(is_testnet: bool) -> Network {
    if is_testnet {
        Network::Testnet
    } else {
        Network::Mainnet
    }
}

/// The counters of the pool of prepared sender contexts of the hybrid suite since the process
/// started. Counts only: nothing about a request.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FfiOhttpSenderPoolStats {
    /// Sealings that used a prepared context.
    pub hits: u64,
    /// Hybrid sealings that found none ready and sealed inline.
    pub misses: u64,
    /// Contexts prepared.
    pub prepared: u64,
    /// Contexts dropped unused for their age.
    pub expired: u64,
    /// Contexts dropped unused because the key changed or the pool was cleared.
    pub discarded: u64,
    /// Preparations that failed.
    pub prepare_failures: u64,
    /// Contexts ready now.
    pub ready: u64,
}

/// The sender-context pool's counters (all zero if they cannot be read).
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_sender_pool_stats() -> FfiOhttpSenderPoolStats {
    std::panic::catch_unwind(|| {
        let s = ohttp_pq::POOL.stats();
        FfiOhttpSenderPoolStats {
            hits: s.hits,
            misses: s.misses,
            prepared: s.prepared,
            expired: s.expired,
            discarded: s.discarded,
            prepare_failures: s.prepare_failures,
            ready: s.ready,
        }
    })
    .unwrap_or_default()
}

/// Lets the sender-context pool fill, and fills it for the networks' hybrid keys on background
/// threads of low priority (the app comes to the foreground, a sync starts); from then on it
/// refills only when a request asks it for one. Returns at once; nothing is prepared for classic keys.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_sender_pool_warm() {
    let _ = std::panic::catch_unwind(|| ohttp_pq::POOL.warm());
}

/// Drops every prepared sender context (the keys stay) and stops refilling until the next warm:
/// when the app goes to the background. The Slipstream engine's own pool is emptied too, and its
/// fill threads stopped until its next key load or request.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_sender_pool_clear() {
    let _ = std::panic::catch_unwind(|| ohttp_pq::POOL.clear());
    let _ = std::panic::catch_unwind(slipstream_core::ohttp::sender_pool::clear);
}

/// The Slipstream engine's sealing statistics as one JSON object (counts and durations only:
/// sealings per suite, pool hits and misses, latency and burst histograms; nothing about a
/// request), for the measurement of a sync on a device. Only in a library built with the feature
/// `ohttp-trace` (QA and debug builds); otherwise, and on an internal failure, null. Free the
/// string with `zcashlc_string_free`.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_slipstream_ohttp_seal_stats_json() -> *mut c_char {
    #[cfg(feature = "ohttp-trace")]
    {
        std::panic::catch_unwind(|| {
            CString::new(slipstream_core::ohttp::sender_pool::seal_stats_json())
                .map_or(ptr::null_mut(), CString::into_raw)
        })
        .unwrap_or(ptr::null_mut())
    }
    #[cfg(not(feature = "ohttp-trace"))]
    {
        ptr::null_mut()
    }
}

/// Starts the Slipstream engine's sealing statistics afresh (before the sync a measurement
/// covers). Only in a library built with the feature `ohttp-trace`; otherwise it does nothing.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_slipstream_ohttp_seal_stats_reset() {
    #[cfg(feature = "ohttp-trace")]
    {
        let _ = std::panic::catch_unwind(slipstream_core::ohttp::sender_pool::reset_seal_stats);
    }
}

/// The sealing benchmark, in nanoseconds, written to `out` (8 values): classic inline p50, p95,
/// hybrid inline p50, p95, hybrid with a prepared context p50, p95, preparation p50, p95, over
/// `iterations` sealings of each kind. Blocks; never on the main thread or the request path. Uses
/// keys and contexts of its own. Returns `false` with the last error set on failure, and always
/// in a library built without the feature `device-benchmarks` (which carries no benchmark code).
///
/// # Safety
///
/// - `out` must be valid for writes of 8 `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_seal_benchmark(iterations: u32, out: *mut u64) -> bool {
    let res = catch_panic(|| {
        if out.is_null() {
            return Err(FfiError::Null("output").into());
        }
        #[cfg(feature = "device-benchmarks")]
        {
            // Lossless: `usize` is at least 32 bits on every Apple target.
            let result = ohttp_pq::seal_benchmark(iterations as usize)?;
            unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, result.len()) };
            Ok(true)
        }
        #[cfg(not(feature = "device-benchmarks"))]
        {
            let _ = iterations;
            Err(FfiError::WithoutDeviceBenchmarks.into())
        }
    });
    unwrap_exc_or(res, false)
}

/// The version 2 envelope benchmark, in nanoseconds, written to `out` (16 values: first
/// acceptance of the process, verify p50, p95, p99, max, cold acceptance p50, p95, p99, max,
/// restart acceptance p50, p95, p99, max, envelope bytes, verify iterations, acceptance
/// iterations). Verifies a synthetic envelope signed with test keys at a fixed time; its
/// anti-rollback state files are scratch files under the app-private directory `dir` and are
/// removed afterwards. Blocks; never on the main thread or the request path. The network
/// settings and their state are not touched. Returns `false` with the last error set on failure,
/// and always in a library built without the feature `device-benchmarks` (which carries neither
/// the benchmark nor its envelope).
///
/// # Safety
///
/// - `dir` must be valid for reads for `dir_len` bytes (UTF-8).
/// - `out` must be valid for writes of 16 `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_envelope_v2_benchmark(
    dir: *const u8,
    dir_len: usize,
    verify_iterations: u32,
    accept_iterations: u32,
    out: *mut u64,
) -> bool {
    let res = catch_panic(|| {
        if out.is_null() {
            return Err(FfiError::Null("output").into());
        }
        #[cfg(feature = "device-benchmarks")]
        {
            let dir = std::path::PathBuf::from(
                std::str::from_utf8(unsafe { bytes(dir, dir_len)? })
                    .map_err(|_| FfiError::NotUtf8("the directory"))?,
            );
            let result = crate::ohttp_envelope_bench::run(
                &dir,
                // Lossless (both): `usize` is at least 32 bits on every Apple target.
                verify_iterations as usize,
                accept_iterations as usize,
            )
            .map_err(FfiError::Benchmark)?;
            unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, result.len()) };
            Ok(true)
        }
        #[cfg(not(feature = "device-benchmarks"))]
        {
            let _ = (dir, dir_len, verify_iterations, accept_iterations);
            Err(FfiError::WithoutDeviceBenchmarks.into())
        }
    });
    unwrap_exc_or(res, false)
}

/// `host` as the configuration's lookups take it. A configured gateway host is lower-case (the
/// configuration refuses any other) and is looked up exactly, while a caller may write a host in
/// any letter case.
fn lookup_host(host: &str) -> String {
    host.to_ascii_lowercase()
}

/// Returns the gateway host the installed configuration has for mainnet (`false`) or testnet
/// (`true`), or null when OHTTP is off for that network, which is not an error: no last error is
/// set. Each result is an independently allocated string freed with `zcashlc_string_free`.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_gateway_host(is_testnet: bool) -> *mut c_char {
    let res = catch_panic(|| {
        let network = if is_testnet {
            Network::Testnet
        } else {
            Network::Mainnet
        };
        match installed_networks().get(network) {
            Some(config) => Ok(CString::new(config.gateway_host())?.into_raw()),
            None => Ok(ptr::null_mut()),
        }
    });
    unwrap_exc_or_null(res)
}

/// Returns the relay URL the installed configuration has for a gateway host, or null if the host
/// is not the gateway of a configured network. Caller host matching ignores ASCII case.
///
/// This is the stable relay, the first of a relay list, always the same: the identity of the
/// route (key-configuration cache and health) and the relay the signed key configuration is
/// fetched through first. A post goes to [`zcashlc_ohttp_choose_relay_for`] instead.
///
/// The string is freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes, with an alignment of `1`,
///   or null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_relay_url_for(
    gateway_host: *const u8,
    gateway_host_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let gateway_host = std::str::from_utf8(unsafe { bytes(gateway_host, gateway_host_len)? })
            .map_err(|_| FfiError::NotUtf8("the gateway host"))?;
        match installed_networks().relay_for(&lookup_host(gateway_host)) {
            Some(relay_url) => Ok(CString::new(relay_url)?.into_raw()),
            None => Ok(ptr::null_mut()),
        }
    });
    unwrap_exc_or_null(res)
}

/// Whether a request (a post or the key configuration fetch) of the gateway `gateway_host` may go
/// to `relay_url` now: `false` only for a relay that a valid version 2 relay weights object
/// excludes (a network with version 2 relay weights on, `zcashlc_ohttp_configure_envelope_v2`).
/// `true` for a host that is no configured gateway and for a network without version 2 relay
/// weights, and on an error (no last error is set).
///
/// # Safety
///
/// - `gateway_host` and `relay_url` must be valid for reads for their lengths, with an alignment
///   of `1`, or null when the length is zero, and must not be mutated for the duration of the
///   call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_relay_permitted(
    gateway_host: *const u8,
    gateway_host_len: usize,
    relay_url: *const u8,
    relay_url_len: usize,
) -> bool {
    std::panic::catch_unwind(|| {
        let (Ok(host), Ok(relay)) = (
            unsafe { bytes(gateway_host, gateway_host_len) }.map(std::str::from_utf8),
            unsafe { bytes(relay_url, relay_url_len) }.map(std::str::from_utf8),
        ) else {
            return true;
        };
        let (Ok(host), Ok(relay)) = (host, relay) else {
            return true;
        };
        let networks = installed_networks();
        match NetworkRule::KnownHosts.network_for(&networks, &lookup_host(host)) {
            Ok(network) => {
                crate::ohttp_weights_v2::relay_use(&networks, network, relay)
                    == crate::ohttp_weights_v2::RelayUse::Permitted
            }
            Err(_) => true,
        }
    })
    .unwrap_or(true)
}

/// `gateway_host` as UTF-8, or an error naming it as the gateway host.
///
/// # Safety
///
/// As for [`bytes`].
unsafe fn gateway_host_arg<'a>(ptr: *const u8, len: usize) -> Result<&'a str, FfiError> {
    std::str::from_utf8(unsafe { bytes(ptr, len)? })
        .map_err(|_| FfiError::NotUtf8("the gateway host"))
}

/// Returns the relay to post ONE request to the gateway `gateway_host` through, or null if the
/// host is not the gateway of a configured network (not an error: no last error is set). Caller
/// host matching ignores ASCII case.
///
/// With a relay list this is a fresh choice on every call (`OhttpNetworks::choose_relay_for`):
/// each relay gets an equal share, and a relay held out after a failure reported with
/// [`zcashlc_ohttp_note_relay_failure_of`] is passed over while another is available. Call it
/// once per post and use the one string it returns for that post, its `Retry-After` pause and its
/// report. Never key a cache on it: the key configuration, its cache and the health of a route
/// belong to the stable relay of [`zcashlc_ohttp_relay_url_for`]. With one relay, that relay.
///
/// The string is freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes, with an alignment of `1`,
///   or null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_choose_relay_for(
    gateway_host: *const u8,
    gateway_host_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let gateway_host = unsafe { gateway_host_arg(gateway_host, gateway_host_len)? };
        match installed_networks().choose_relay_for(&lookup_host(gateway_host)) {
            Some(relay_url) => Ok(CString::new(relay_url)?.into_raw()),
            None => Ok(ptr::null_mut()),
        }
    });
    unwrap_exc_or_null(res)
}

/// The relay for ONE post, as [`zcashlc_ohttp_choose_relay_for`], passing over the relays listed in
/// `excluded` (relay URLs as
/// [`zcashlc_ohttp_relays_for`] gives them, one per line, `\n`-separated; empty for none): those
/// the caller cannot send to now, such as relays it keeps paused itself
/// (`OhttpNetworks::choose_relay_for_where`). An excluded relay is never returned and never let
/// through as the probe after its hold, so no probe is spent on a request that is not sent.
///
/// Returns null, with no last error, when no relay can take the request now (every relay
/// excluded, or every one left has its probe out: fail the request locally, nothing sent) and
/// when the host is not the gateway of a configured network. A relay paused by a `Retry-After`
/// the core knows of may still be returned: check the pause before sending. The string is freed
/// with `zcashlc_string_free`.
///
/// With a relay, `probe_out` receives the choice's probe token (`RelayProbe::to_raw`; 0, `NONE`,
/// for a post that is no probe): keep it with the post and pass it back, unchanged, with its
/// report ([`zcashlc_ohttp_note_relay_failure_of`], [`zcashlc_ohttp_note_relay_success_of`],
/// [`zcashlc_ohttp_note_relay_answered_of`]), so that a late report never ends a newer probe.
/// Without one it receives 0.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes and `excluded` for
///   `excluded_len` bytes, each with an alignment of `1`, or null when the length is zero, and
///   must not be mutated for the duration of the call.
/// - `probe_out` must be valid for a write of a `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_choose_relay_for_where(
    gateway_host: *const u8,
    gateway_host_len: usize,
    excluded: *const u8,
    excluded_len: usize,
    probe_out: *mut u64,
) -> *mut c_char {
    if !probe_out.is_null() {
        unsafe { *probe_out = RelayProbe::NONE.to_raw() };
    }
    let probe_out = AssertUnwindSafe(probe_out);
    let res = catch_panic(|| {
        let probe_out = *probe_out;
        if probe_out.is_null() {
            return Err(anyhow!("missing probe output"));
        }
        let gateway_host = unsafe { gateway_host_arg(gateway_host, gateway_host_len)? };
        let excluded = std::str::from_utf8(unsafe { bytes(excluded, excluded_len)? })
            .map_err(|_| anyhow!("the excluded relays are not UTF-8"))?;
        let excluded: Vec<&str> = excluded.split('\n').filter(|url| !url.is_empty()).collect();
        let networks = installed_networks();
        match networks
            .choose_relay_for_where(&lookup_host(gateway_host), |url| !excluded.contains(&url))
        {
            Some((relay_url, probe)) => {
                let relay_url = CString::new(relay_url)?.into_raw();
                unsafe { *probe_out = probe.to_raw() };
                Ok(relay_url)
            }
            None => Ok(ptr::null_mut()),
        }
    });
    unwrap_exc_or_null(res)
}

/// Returns every relay the installed configuration has for a gateway host, in configuration order,
/// one per line (`\n`-separated, no trailing newline; a relay URL holds no control character), or
/// null if the host is not the gateway of a configured network (not an error: no last error is
/// set). The first line is the stable relay of [`zcashlc_ohttp_relay_url_for`]; the others follow in
/// the order a failed key-configuration fetch tries them. Caller host matching ignores ASCII case.
///
/// The string is freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes, with an alignment of `1`,
///   or null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_relays_for(
    gateway_host: *const u8,
    gateway_host_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let gateway_host = unsafe { gateway_host_arg(gateway_host, gateway_host_len)? };
        let networks = installed_networks();
        let Some(config) = networks
            .network_of_host(&lookup_host(gateway_host))
            .and_then(|network| networks.get(network))
        else {
            return Ok(ptr::null_mut());
        };
        let lines: Vec<&str> = config.relays().iter().map(|relay| relay.url()).collect();
        Ok(CString::new(lines.join("\n"))?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// The relays to fetch the signed key configuration of the gateway `gateway_host` through, in the
/// order to try them, one per line as [`zcashlc_ohttp_relays_for`] gives them: the list order,
/// or with version 2 relay weights on the crate's own order (no excluded relay, the first drawn
/// at random among the relays above weight 0, those of weight 0 last;
/// `ohttp_relay_sources::key_sources`). Each is still checked with
/// [`zcashlc_ohttp_relay_permitted`] right before its fetch. Null if the host is not the gateway
/// of a configured network or no relay is left (not an error: no last error is set).
///
/// The string is freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes, with an alignment of `1`,
///   or null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_key_sources_for(
    profile: u32,
    gateway_host: *const u8,
    gateway_host_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let profile = profile_from_id(profile)?;
        let gateway_host = unsafe { gateway_host_arg(gateway_host, gateway_host_len)? };
        let networks = installed_networks();
        let Some(config) = networks
            .network_of_host(&lookup_host(gateway_host))
            .and_then(|network| networks.get(network))
        else {
            return Ok(ptr::null_mut());
        };
        let sources = crate::ohttp_relay_sources::key_sources(config, profile.signed_config_url);
        if sources.is_empty() {
            return Ok(ptr::null_mut());
        }
        Ok(CString::new(sources.join("\n"))?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// The relays to ask for the version 2 relay weights object alone after a key fetch for the
/// gateway `gateway_host` succeeded with an envelope that gave no valid object
/// (`OhttpKey::weights_supplied` false), at `now_secs` (Unix time), one per line: null unless
/// one is due (none held, or the newest one held in the last quarter of its validity); never an
/// excluded relay or one of
/// weight 0 (`ohttp_relay_sources::weights_only_sources`). The caller asks at most two of them,
/// briefly, and hands each envelope to [`zcashlc_ohttp_take_relay_weights`].
///
/// The string is freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes, with an alignment of `1`,
///   or null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_relay_weights_sources(
    gateway_host: *const u8,
    gateway_host_len: usize,
    now_secs: u64,
) -> *mut c_char {
    let res = catch_panic(|| {
        let gateway_host = unsafe { gateway_host_arg(gateway_host, gateway_host_len)? };
        let networks = installed_networks();
        let Some(config) = networks
            .network_of_host(&lookup_host(gateway_host))
            .and_then(|network| networks.get(network))
        else {
            return Ok(ptr::null_mut());
        };
        let sources = crate::ohttp_relay_sources::weights_only_sources(config, now_secs);
        if sources.is_empty() {
            return Ok(ptr::null_mut());
        }
        Ok(CString::new(sources.join("\n"))?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// Verifies the key-configuration envelope `json` of another source for the gateway
/// `gateway_host` at `now_secs` and takes the version 2 relay weights object it carries: accepted
/// like any other envelope of the network (both signatures, the anti-rollback state), its key
/// neither returned nor recorded. Returns whether it gave a valid object; `false` also for a
/// network without the version 2 envelope and for an envelope that is refused (the last error
/// then says why).
///
/// Blocks on the anti-rollback state's storage: never on a thread that must not wait.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes and `json` for
///   `json_len` bytes, each with an alignment of `1`, or null when the length is zero, and must
///   not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_take_relay_weights(
    profile: u32,
    gateway_host: *const u8,
    gateway_host_len: usize,
    json: *const u8,
    json_len: usize,
    now_secs: u64,
) -> bool {
    let res = catch_panic(|| {
        let profile = profile_from_id(profile)?;
        let host = unsafe { gateway_host_arg(gateway_host, gateway_host_len)? };
        let json = unsafe { bytes(json, json_len)? };
        let networks = installed_networks();
        let network = profile
            .network_rule
            .network_for(&networks, &lookup_host(host))?;
        let Some((verifier, state)) = ohttp_pq::envelope_v2_with_state(network) else {
            return Ok(false);
        };
        let accepted = ohttp_pq::accept_envelope_v2(
            &verifier,
            &state,
            json,
            now_secs,
            &profile.key_selection,
            networks.get(network),
        )?;
        Ok(accepted.weights_supplied == ohttp_pq::WeightsObject::Supplied)
    });
    unwrap_exc_or(res, false)
}

/// The instant the relay clock counts from: the first use of the clock in this process.
fn relay_clock_origin() -> Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

/// The relay clock now: monotonic nanoseconds since an origin fixed for the process. Take it just
/// before a post is sent and pass it, as `sent_at_ns`, to [`zcashlc_ohttp_note_relay_failure_of`]
/// or [`zcashlc_ohttp_note_relay_success_of`] once its outcome is known. Only differences between
/// two readings of this clock mean anything.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_relay_clock_now() -> u64 {
    u64::try_from(relay_clock_origin().elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// The instant of a reading of [`zcashlc_ohttp_relay_clock_now`]. A reading that lies ahead of the
/// clock (none the clock gave) is taken as now.
fn relay_sent_at(sent_at_ns: u64) -> Instant {
    let now = Instant::now();
    relay_clock_origin()
        .checked_add(Duration::from_nanos(sent_at_ns))
        .map_or(now, |sent_at| sent_at.min(now))
}

/// The relay URL argument of a report, as UTF-8.
///
/// # Safety
///
/// As for [`bytes`].
unsafe fn relay_url_arg<'a>(ptr: *const u8, len: usize) -> Result<&'a str, FfiError> {
    std::str::from_utf8(unsafe { bytes(ptr, len)? }).map_err(|_| FfiError::NotUtf8("the relay URL"))
}

/// Reports that a post sent through the relay at `relay_url` with the probe token `probe` (as for
/// [`zcashlc_ohttp_note_relay_failure_of`]) got an outer status for which
/// [`zcashlc_ohttp_relay_status_answered`] is true: the relay delivered and the gateway refused.
/// Neutral (`RelaySelector::note_answered_of`): it ends the relay's probe if `probe` is still its
/// current one, neither a success nor a failure. The request is still refused and never sent again.
///
/// Returns false, with the last error set, only for a URL that is not UTF-8.
///
/// # Safety
///
/// - `relay_url` must be valid for reads for `relay_url_len` bytes, with an alignment of `1`, or
///   null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_note_relay_answered_of(
    relay_url: *const u8,
    relay_url_len: usize,
    probe: u64,
) -> bool {
    let res = catch_panic(|| {
        let relay_url = unsafe { relay_url_arg(relay_url, relay_url_len)? };
        RelaySelector::global().note_answered_of(relay_url, RelayProbe::from_raw(probe));
        Ok(true)
    });
    unwrap_exc_or(res, false)
}

/// Whether an outer `status` is the gateway's refusal delivered by the relay (`400`, `409`, `413`,
/// `415`, `422`, `426`, `relay_status_answered`), to be reported with
/// [`zcashlc_ohttp_note_relay_answered_of`]. The request is not sent again whatever the answer.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_relay_status_answered(status: u16) -> bool {
    relay_status_answered(status)
}

/// Reports that a post sent through the relay at `relay_url` at `sent_at_ns` (a reading of
/// [`zcashlc_ohttp_relay_clock_now`] taken just before the post) failed in a way another relay may
/// not: no connection, a TLS failure, a broken exchange, an answer that does not open, a success
/// that is no sealed answer, or an outer status for which
/// [`zcashlc_ohttp_relay_status_fails_over`] is true. Where its relay list has another relay, the
/// relay is then held out of [`zcashlc_ohttp_choose_relay_for`] for a while
/// (`RelaySelector::note_failure_of_probe`). `probe` is the token the post's choice gave
/// ([`zcashlc_ohttp_choose_relay_for_where`]), 0 for a post chosen without one. Nothing is resent.
///
/// Not for a timeout that the caller's own short deadline caused, a size-limit failure or a
/// cancellation: those say nothing about the relay.
///
/// Returns false, with the last error set, only for an argument that is not UTF-8.
///
/// # Safety
///
/// - `relay_url` must be valid for reads for `relay_url_len` bytes, with an alignment of `1`, or
///   null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_note_relay_failure_of(
    relay_url: *const u8,
    relay_url_len: usize,
    sent_at_ns: u64,
    probe: u64,
) -> bool {
    let res = catch_panic(|| {
        let relay_url = unsafe { relay_url_arg(relay_url, relay_url_len)? };
        RelaySelector::global().note_failure_of_probe(
            relay_url,
            relay_sent_at(sent_at_ns),
            RelayProbe::from_raw(probe),
        );
        Ok(true)
    });
    unwrap_exc_or(res, false)
}

/// Reports that the sealed answer to a post sent through the relay at `relay_url` at
/// `sent_at_ns` (as for [`zcashlc_ohttp_note_relay_failure_of`]) completed: the relay's failure hold
/// ends (`RelaySelector::note_success_of_probe`), unless a request sent later failed meanwhile.
/// `probe` is the post's probe token, as for [`zcashlc_ohttp_note_relay_failure_of`].
///
/// Returns false, with the last error set, only for an argument that is not UTF-8.
///
/// # Safety
///
/// - `relay_url` must be valid for reads for `relay_url_len` bytes, with an alignment of `1`, or
///   null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_note_relay_success_of(
    relay_url: *const u8,
    relay_url_len: usize,
    sent_at_ns: u64,
    probe: u64,
) -> bool {
    let res = catch_panic(|| {
        let relay_url = unsafe { relay_url_arg(relay_url, relay_url_len)? };
        RelaySelector::global().note_success_of_probe(
            relay_url,
            relay_sent_at(sent_at_ns),
            RelayProbe::from_raw(probe),
        );
        Ok(true)
    });
    unwrap_exc_or(res, false)
}

/// Reports that the relay at `relay_url` asked for a pause of `delay_ms` milliseconds (a `429` and its
/// `Retry-After`, capped at the core's maximum) before its next request (`RelayBackoff::global`).
/// [`zcashlc_ohttp_choose_relay_for`] then passes the relay over while the pause runs and another
/// relay of its list is not paused, so that a request it chooses is one that will be sent. A shorter
/// pause never cuts a running one short.
///
/// Returns false, with the last error set, only for a URL that is not UTF-8.
///
/// # Safety
///
/// - `relay_url` must be valid for reads for `relay_url_len` bytes, with an alignment of `1`, or
///   null when the length is zero, and must not be mutated for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_note_relay_pause(
    relay_url: *const u8,
    relay_url_len: usize,
    delay_ms: u64,
) -> bool {
    let res = catch_panic(|| {
        let relay_url = unsafe { relay_url_arg(relay_url, relay_url_len)? };
        RelayBackoff::global().note(relay_url, Duration::from_millis(delay_ms));
        Ok(true)
    });
    unwrap_exc_or(res, false)
}

/// Whether an outer `status` from a relay counts as that relay's failure, to be reported with
/// [`zcashlc_ohttp_note_relay_failure_of`]: `429`, any `5xx`, a redirect, and
/// `401`/`403`/`404`/`405`/`407`/`421` (`relay_status_fails_over`). The request is not sent again
/// whatever the answer.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_relay_status_fails_over(status: u16) -> bool {
    relay_status_fails_over(status)
}

/// The client's own request headers and key-configuration cache rules under the profile.
///
/// Returns null for an unknown profile; the result is freed with
/// [`zcashlc_free_ohttp_profile_info`].
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_profile_info(profile: u32) -> *mut OhttpProfileInfo {
    let res = catch_panic(|| {
        let profile = profile_from_id(profile)?;
        let (post_headers, post_headers_len) =
            ptr_from_vec(pack_fields(&as_fields(profile.headers.relay_post(None)))?);
        let (key_fetch_headers, key_fetch_headers_len) = ptr_from_vec(pack_fields(&as_fields(
            profile.headers.key_fetch_signed(None),
        ))?);

        Ok(Box::into_raw(Box::new(OhttpProfileInfo {
            post_headers,
            post_headers_len,
            key_fetch_headers,
            key_fetch_headers_len,
            cache_refresh_margin_secs: profile.cache.refresh_margin_secs,
            drop_before_refetch: profile.cache.drop_before_refetch,
            trace_on_key_fetch: profile.headers.trace_on_key_fetch,
        })))
    });
    unwrap_exc_or_null(res)
}

/// Frees an [`OhttpProfileInfo`].
///
/// # Safety
///
/// - `ptr` must be null or a pointer returned by [`zcashlc_ohttp_profile_info`] that has not been
///   freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_free_ohttp_profile_info(ptr: *mut OhttpProfileInfo) {
    if !ptr.is_null() {
        let info = unsafe { Box::from_raw(ptr) };
        free_ptr_from_vec(info.post_headers, info.post_headers_len);
        free_ptr_from_vec(info.key_fetch_headers, info.key_fetch_headers_len);
    }
}

/// The network of a gateway host for the DNS source: the network whose gateway the host is in
/// `networks`, its letter case ignored, as for the key-config verification.
///
/// # Safety
///
/// - `host` must be valid for reads for `host_len` bytes, or null when the length is zero.
unsafe fn dns_network(
    networks: &OhttpNetworks,
    host: *const u8,
    host_len: usize,
) -> Result<Network, FfiError> {
    let host = std::str::from_utf8(unsafe { bytes(host, host_len)? })
        .map_err(|_| FfiError::NotUtf8("the gateway host"))?;
    Ok(NetworkRule::KnownHosts.network_for(networks, &lookup_host(host))?)
}

/// The keys DNS name of `host`'s network when that network requires the version 2 envelope.
unsafe fn dns_v2_keys_name(host: *const u8, host_len: usize) -> Result<Option<String>, FfiError> {
    let networks = installed_networks();
    let network = unsafe { dns_network(&networks, host, host_len)? };
    if ohttp_pq::envelope_v2(network).is_none() {
        return Ok(None);
    }
    Ok(networks.get(network).map(|c| c.keys_dns_name().to_owned()))
}

/// Whether `gateway_host`'s network requires the version 2 envelope: its DNS source is then the
/// version 2 manifest and parts ([`zcashlc_ohttp_doh_v2_manifest_url`]), never the version 1
/// record. `false` also for a host that is no configured gateway.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes, or null when it is 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_dns_v2_required(
    gateway_host: *const u8,
    gateway_host_len: usize,
) -> bool {
    let res =
        catch_panic(|| Ok(unsafe { dns_v2_keys_name(gateway_host, gateway_host_len) }?.is_some()));
    unwrap_exc_or(res, false)
}

/// The DoH query URL at resolver `index` of the version 2 manifest of `gateway_host`'s network.
/// Null with the last error set when the network does not use the version 2 envelope.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes, or null when it is 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_doh_v2_manifest_url(
    index: u32,
    gateway_host: *const u8,
    gateway_host_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let name = unsafe { dns_v2_keys_name(gateway_host, gateway_host_len)? }
            .ok_or(FfiError::NotVersion2)?;
        let resolver = zodl_ohttp_client::DOH_RESOLVERS
            // Lossless: `usize` is at least 32 bits on every Apple target.
            .get(index as usize)
            .ok_or(FfiError::NoDohResolver(index))?;
        Ok(CString::new(ohttp_pq::dns_v2_manifest_url(&name, resolver))?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// The DoH query URLs at resolver `index` of the parts the version 2 manifest in the DoH answer
/// `manifest` names, joined by newlines in index order. Null with the last error set for a
/// manifest that does not check out. Freed with `zcashlc_string_free`.
///
/// # Safety
///
/// - `gateway_host` and `manifest` must be valid for reads for their lengths, or null when 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_doh_v2_part_urls(
    index: u32,
    gateway_host: *const u8,
    gateway_host_len: usize,
    manifest: *const u8,
    manifest_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let name = unsafe { dns_v2_keys_name(gateway_host, gateway_host_len)? }
            .ok_or(FfiError::NotVersion2)?;
        let resolver = zodl_ohttp_client::DOH_RESOLVERS
            // Lossless: `usize` is at least 32 bits on every Apple target.
            .get(index as usize)
            .ok_or(FfiError::NoDohResolver(index))?;
        let manifest = unsafe { bytes(manifest, manifest_len)? };
        let urls = ohttp_pq::dns_v2_part_urls(&name, resolver, manifest)?;
        Ok(CString::new(urls.join("\n"))?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// The version 2 envelope assembled from the DoH answers to the manifest (`manifest`) and to its
/// parts: `parts` holds the answers one after another, `part_lens` their `part_count` lengths, in
/// index order. Verify it with [`zcashlc_ohttp_verify_key_config`] like one fetched through the
/// relay (the same verifier, budget and anti-rollback state). Returns the bytes (length in
/// `*envelope_len_out`) to free with [`zcashlc_ohttp_free_bytes`], or null with the last error.
///
/// # Safety
///
/// - `gateway_host`, `manifest` and `parts` must be valid for reads for their lengths (`parts`
///   for the sum of `part_lens`), or null when 0; `part_lens` for `part_count` values;
///   `envelope_len_out` must be valid for writes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zcashlc_ohttp_doh_v2_assemble(
    gateway_host: *const u8,
    gateway_host_len: usize,
    manifest: *const u8,
    manifest_len: usize,
    parts: *const u8,
    parts_len: usize,
    part_lens: *const usize,
    part_count: usize,
    envelope_len_out: *mut usize,
) -> *mut u8 {
    let res = catch_panic(|| {
        if envelope_len_out.is_null() {
            return Err(FfiError::Null("envelope length output").into());
        }
        let name = unsafe { dns_v2_keys_name(gateway_host, gateway_host_len)? }
            .ok_or(FfiError::NotVersion2)?;
        let manifest = unsafe { bytes(manifest, manifest_len)? };
        let all = unsafe { bytes(parts, parts_len)? };
        let lens: &[usize] = if part_count == 0 {
            &[]
        } else if part_lens.is_null() {
            return Err(FfiError::Null("part lengths").into());
        } else {
            unsafe { std::slice::from_raw_parts(part_lens, part_count) }
        };
        let mut split = Vec::with_capacity(lens.len());
        let mut at = 0usize;
        for &len in lens {
            let end = at
                .checked_add(len)
                .filter(|&end| end <= all.len())
                .ok_or(FfiError::PartLengthsExceed)?;
            split.push(&all[at..end]);
            at = end;
        }
        if at != all.len() {
            return Err(FfiError::PartLengthsShort.into());
        }
        let envelope = ohttp_pq::dns_v2_assemble(&name, manifest, &split)?;
        let (ptr, len) = ptr_from_vec(envelope);
        unsafe { *envelope_len_out = len };
        Ok(ptr)
    });
    unwrap_exc_or_null(res)
}

/// The number of DNS-over-HTTPS resolvers of the signed Key Configuration DNS source, tried in
/// index order by [`zcashlc_ohttp_doh_query_url`].
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_doh_resolver_count() -> u32 {
    zodl_ohttp_client::DOH_RESOLVERS.len() as u32
}

/// The DoH (JSON API) query URL of resolver `index` for the TXT record of `gateway_host`'s network,
/// the keys DNS name of the installed configuration. Send it with `accept: application/dns-json`,
/// only after the relay source failed.
///
/// Returns a NUL-terminated string to free with [`zcashlc_string_free`], or null with the error
/// in the thread-local last error.
///
/// # Safety
///
/// - `gateway_host` must be valid for reads for `gateway_host_len` bytes, or null when the length
///   is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_doh_query_url(
    index: u32,
    gateway_host: *const u8,
    gateway_host_len: usize,
) -> *mut c_char {
    let res = catch_panic(|| {
        let networks = installed_networks();
        let network = unsafe { dns_network(&networks, gateway_host, gateway_host_len)? };
        let resolver = zodl_ohttp_client::DOH_RESOLVERS
            // Lossless: `usize` is at least 32 bits on every Apple target.
            .get(index as usize)
            .ok_or(FfiError::NoDohResolver(index))?;
        // The host's network came from `networks`, which therefore configures it.
        let url = zodl_ohttp_client::doh_query_url(&networks, resolver, network)
            .ok_or_else(|| anyhow!("SDK invariant: missing OHTTP DNS configuration"))?;
        Ok(CString::new(url)?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// The signed envelope carried by a DoH JSON response (`doh_body`) for `gateway_host`'s network,
/// under the keys DNS name of the installed configuration; verify it with
/// [`zcashlc_ohttp_verify_key_config`] like one fetched through the relay.
///
/// Returns the envelope bytes (length in `*envelope_len_out`) to free with
/// [`zcashlc_ohttp_free_bytes`], or null with the error in the thread-local last error.
///
/// # Safety
///
/// - `doh_body` and `gateway_host` must be valid for reads for their lengths, or null when the
///   length is zero; `envelope_len_out` must be valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_envelope_from_doh_json(
    doh_body: *const u8,
    doh_body_len: usize,
    gateway_host: *const u8,
    gateway_host_len: usize,
    envelope_len_out: *mut usize,
) -> *mut u8 {
    let res = catch_panic(|| {
        let body = unsafe { bytes(doh_body, doh_body_len)? };
        let networks = installed_networks();
        let network = unsafe { dns_network(&networks, gateway_host, gateway_host_len)? };
        let (ptr, len) = ptr_from_vec(zodl_ohttp_client::envelope_from_doh_json(
            &networks, body, network,
        )?);
        unsafe { *envelope_len_out = len };
        Ok(ptr)
    });
    unwrap_exc_or_null(res)
}

/// Frees bytes returned by [`zcashlc_ohttp_envelope_from_doh_json`].
///
/// # Safety
///
/// - `ptr` must be null or returned by that function with this `len`, and not freed before.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_free_bytes(ptr: *mut u8, len: usize) {
    free_ptr_from_vec(ptr, len);
}

#[cfg(test)]
mod pq_ffi_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ohttp_config::{example, install_for_test, lock_installed_networks};
    use crate::{zcashlc_clear_last_error, zcashlc_error_message_utf8, zcashlc_last_error_length};
    use zodl_ohttp_client::{
        CONTENT_TYPE_CHUNKED_REQ, CONTENT_TYPE_CHUNKED_RES, MAX_REFUSED_DETAIL_CHARS,
        OhttpConfigParams, OhttpNetworks,
    };

    #[test]
    fn gateway_host_lookup_returns_independently_owned_configured_strings() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());
        for (testnet, expected) in [
            (false, example::MAINNET.gateway_host),
            (true, example::TESTNET.gateway_host),
        ] {
            let first = zcashlc_ohttp_gateway_host(testnet);
            let second = zcashlc_ohttp_gateway_host(testnet);
            assert!(!first.is_null());
            assert!(!second.is_null());
            assert_ne!(first, second);
            unsafe { zcashlc_string_free(first) };
            assert_eq!(
                unsafe { CStr::from_ptr(second) }.to_str().unwrap(),
                expected
            );
            unsafe { zcashlc_string_free(second) };
        }
    }

    #[test]
    fn gateway_host_is_null_when_off() {
        let _guard = lock_installed_networks();
        install_for_test(
            OhttpNetworks::new(Some(example::config(example::MAINNET)), None).expect("mainnet"),
        );
        zcashlc_clear_last_error();
        assert!(zcashlc_ohttp_gateway_host(true).is_null());
        assert_eq!(zcashlc_last_error_length(), 0, "off is not an error");
        let mainnet = zcashlc_ohttp_gateway_host(false);
        assert!(!mainnet.is_null());
        assert_eq!(
            unsafe { CStr::from_ptr(mainnet) }.to_str().unwrap(),
            example::MAINNET.gateway_host
        );
        unsafe { zcashlc_string_free(mainnet) };

        install_for_test(OhttpNetworks::default());
        for testnet in [false, true] {
            assert!(zcashlc_ohttp_gateway_host(testnet).is_null());
            assert_eq!(zcashlc_last_error_length(), 0, "off is not an error");
        }
    }

    #[test]
    fn relay_url_for_ignores_case() {
        let relay_url_for = |host: &str| {
            let relay = unsafe { zcashlc_ohttp_relay_url_for(host.as_ptr(), host.len()) };
            if relay.is_null() {
                return None;
            }
            let url = unsafe { CStr::from_ptr(relay) }
                .to_str()
                .unwrap()
                .to_owned();
            unsafe { zcashlc_string_free(relay) };
            Some(url)
        };
        let _guard = lock_installed_networks();
        install_for_test(example::networks());
        for params in [example::MAINNET, example::TESTNET] {
            let host = params.gateway_host;
            // The configured spelling, every other letter upper-cased, and all of them.
            let mixed: String = host
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            for caller in [host.to_owned(), mixed, host.to_ascii_uppercase()] {
                assert_eq!(
                    relay_url_for(&caller).as_deref(),
                    Some(params.relay_url),
                    "{caller}"
                );
            }
            assert_eq!(relay_url_for(&format!("{host}.attacker.example")), None);
        }

        // With OHTTP off for its network, a gateway host has no relay in any case.
        install_for_test(OhttpNetworks::default());
        for host in [example::MAINNET.gateway_host, example::TESTNET.gateway_host] {
            assert_eq!(relay_url_for(host), None);
            assert_eq!(relay_url_for(&host.to_ascii_uppercase()), None);
        }
    }

    /// A public synthetic envelope for testnet, valid from 1_700_000_000 to 1_700_021_600, that
    /// carries one key configuration (key id 1, an X25519 key of 32 `0xcd` bytes). It is signed by
    /// [`FIXTURE_SIGNING_KEY`]; Slipstream's tests verify the same envelope.
    const FIXTURE_ENVELOPE: &[u8] = br#"{"v":1,"network":"testnet","configs":"ACkBACDNzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3NzQAEAAEAAQ==","not_before":1700000000,"not_after":1700021600,"key_id":"1325b850","sig":"l7xx3/Q7BNFQfnt79s+enN5Lk6KC8S9f1mE9ZhSjaYGxqeSLRyuwgddKLBhwz1boZ2y2q7oWwkmGuUd5GllVDg=="}"#;

    /// The signer of [`FIXTURE_ENVELOPE`]: the public test key of the shared core's signed
    /// key-configuration test vector (seed `0x22` × 32, key id `1325b850`).
    const FIXTURE_SIGNING_KEY: &str =
        "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";

    #[test]
    fn verify_key_config_uses_installed_signing_key() {
        let verify = |host: &str| unsafe {
            zcashlc_ohttp_verify_key_config(
                IOS,
                host.as_ptr(),
                host.len(),
                FIXTURE_ENVELOPE.as_ptr(),
                FIXTURE_ENVELOPE.len(),
                1_700_000_060,
            )
        };
        let _guard = lock_installed_networks();

        // Testnet configured with the envelope's signer: it verifies, for the testnet gateway in
        // any letter case.
        install_for_test(
            OhttpNetworks::new(
                Some(example::config(example::MAINNET)),
                Some(example::config(OhttpConfigParams {
                    signing_pubkey: FIXTURE_SIGNING_KEY,
                    ..example::TESTNET
                })),
            )
            .expect("example networks"),
        );
        for host in [
            example::TESTNET.gateway_host.to_owned(),
            example::TESTNET.gateway_host.to_ascii_uppercase(),
        ] {
            zcashlc_clear_last_error();
            let key = verify(&host);
            assert!(!key.is_null(), "{host}: {}", last_error_message());
            {
                let key = unsafe { &*key };
                assert_eq!(key.network, 1);
                assert_eq!(key.not_after, 1_700_021_600);
                let bytes = unsafe { slice(key.key, key.key_len) };
                assert_eq!(bytes[0], 1);
                assert_eq!(bytes[1..], [0xcd; 32]);
                assert_eq!(key.suite, 0x0020);
            }
            unsafe { zcashlc_free_ohttp_key(key) };
        }
        // Signed for testnet, so not for the mainnet gateway.
        zcashlc_clear_last_error();
        assert!(verify(example::MAINNET.gateway_host).is_null());
        assert!(last_error_message().contains("signed for another network, not mainnet"));

        // Another testnet signing key installed: the same envelope is refused by its signer.
        install_for_test(example::networks());
        zcashlc_clear_last_error();
        assert!(verify(example::TESTNET.gateway_host).is_null());
        assert!(
            last_error_message().contains("signed by another key"),
            "{}",
            last_error_message()
        );

        // OHTTP off: the host is not a gateway, so there is no signing key to check against.
        install_for_test(OhttpNetworks::default());
        zcashlc_clear_last_error();
        assert!(verify(example::TESTNET.gateway_host).is_null());
        assert!(last_error_message().contains("no OHTTP network configured"));
        zcashlc_clear_last_error();
    }

    /// The thread's last error, which the Swift side maps by its prefix (`OHTTPError.native`).
    fn last_error_message() -> String {
        let len = zcashlc_last_error_length();
        assert!(len > 0);
        let mut error = vec![0u8; len as usize];
        let copied =
            unsafe { zcashlc_error_message_utf8(error.as_mut_ptr().cast::<c_char>(), len) };
        assert_eq!(copied, len);
        unsafe { CStr::from_ptr(error.as_ptr().cast::<c_char>()) }
            .to_str()
            .unwrap()
            .to_owned()
    }

    /// The 16-byte response nonce, then a non-final chunk of 20 bytes that does not authenticate
    /// (no AES-GCM ciphertext under the request's secret).
    fn tampered_non_final_chunk() -> Vec<u8> {
        let mut wire = vec![0u8; 16];
        wire.push(20);
        wire.extend_from_slice(&[0u8; 20]);
        wire
    }

    /// The profile number of iOS (`ClientProfile::IOS`).
    const IOS: u32 = 2;

    #[test]
    fn the_key_is_33_bytes_for_the_classic_suite() {
        assert_eq!(zodl_ohttp_client::KEY_BYTES, 33);
        assert_eq!(zodl_ohttp_client::HYBRID_KEY_BYTES, 1668);
    }

    /// A gateway key: id 7 and the X25519 base point, a valid public key.
    fn gateway_key() -> [u8; 33] {
        let mut key = [0; 33];
        key[0] = 7;
        key[1] = 9;
        key
    }

    unsafe fn slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
        unsafe { bytes(ptr, len) }.unwrap()
    }

    fn seal(path: &[u8], key: &[u8; 33]) -> *mut OhttpSealed {
        let headers = pack_fields(&[(b"x-test".to_vec(), b"1".to_vec())]).unwrap();
        unsafe {
            zcashlc_ohttp_encapsulate(
                IOS,
                key.as_ptr(),
                key.len(),
                b"GET".as_ptr(),
                3,
                b"https".as_ptr(),
                5,
                b"gateway.example".as_ptr(),
                15,
                path.as_ptr(),
                path.len(),
                headers.as_ptr(),
                headers.len(),
                ptr::null(),
                0,
                ohttp_pq::SUITE_UNPINNED,
                u8::MAX,
            )
        }
    }

    #[test]
    fn encapsulated_request_lowercases_only_authority() {
        use hpke::{Deserializable, Kem, Serializable};
        type KemType = hpke::kem::X25519HkdfSha256;
        let (private, public) = KemType::derive_keypair(&[42; 32]);
        let mut key = [0; 33];
        key[0] = 7;
        key[1..].copy_from_slice(&public.to_bytes());
        let method = b"CuStOm";
        let scheme = b"hTtPs";
        let authority = b"GaTeWaY.Example:8443";
        let path = b"/MiXeD/Path?Query=VaLuE";
        let body = b"MiXeD body\x00\xff";
        let headers = pack_fields(&[(b"x-test".to_vec(), b"MiXeD".to_vec())]).unwrap();
        let sealed = unsafe {
            zcashlc_ohttp_encapsulate(
                IOS,
                key.as_ptr(),
                key.len(),
                method.as_ptr(),
                method.len(),
                scheme.as_ptr(),
                scheme.len(),
                authority.as_ptr(),
                authority.len(),
                path.as_ptr(),
                path.len(),
                headers.as_ptr(),
                headers.len(),
                body.as_ptr(),
                body.len(),
                ohttp_pq::SUITE_UNPINNED,
                u8::MAX,
            )
        };
        let (opener, wire) = take_opener(sealed);
        unsafe { zcashlc_ohttp_opener_free(opener) };
        let enc = <KemType as Kem>::EncappedKey::from_bytes(&wire[7..39]).unwrap();
        let mut info = b"message/bhttp chunked request\0".to_vec();
        info.extend_from_slice(&wire[..7]);
        let mut receiver = hpke::setup_receiver::<
            hpke::aead::AesGcm128,
            hpke::kdf::HkdfSha256,
            KemType,
        >(&hpke::OpModeR::Base, &private, &enc, &info)
        .unwrap();
        let mut chunks = &wire[39..];
        let mut plaintext = Vec::new();
        loop {
            let length = read_wire_varint(&mut chunks);
            if length == 0 {
                plaintext.extend(receiver.open(chunks, b"final").unwrap());
                break;
            }
            let (chunk, rest) = chunks.split_at(length);
            plaintext.extend(receiver.open(chunk, b"").unwrap());
            chunks = rest;
        }
        // Decode known-length Binary HTTP independently of the request encoder.
        let mut message = plaintext.as_slice();
        assert_eq!(read_wire_varint(&mut message), 0);
        assert_eq!(read_wire_field(&mut message), method);
        assert_eq!(read_wire_field(&mut message), scheme);
        assert_eq!(read_wire_field(&mut message), b"gateway.example:8443");
        assert_eq!(read_wire_field(&mut message), path);
        let mut fields = read_wire_field(&mut message);
        let mut found_header = false;
        while !fields.is_empty() {
            let name = read_wire_field(&mut fields);
            let value = read_wire_field(&mut fields);
            if name == b"x-test" {
                assert_eq!(value, b"MiXeD");
                found_header = true;
            }
        }
        assert!(found_header);
        assert_eq!(read_wire_field(&mut message), body);
        assert!(read_wire_field(&mut message).is_empty());
        assert!(message.iter().all(|byte| *byte == 0));
    }

    fn read_wire_varint(input: &mut &[u8]) -> usize {
        let width = 1 << (input[0] >> 6);
        let (encoded, rest) = input.split_at(width);
        let mut value = usize::from(encoded[0] & 0x3f);
        for byte in &encoded[1..] {
            value = (value << 8) | usize::from(*byte);
        }
        *input = rest;
        value
    }

    fn read_wire_field<'a>(input: &mut &'a [u8]) -> &'a [u8] {
        let length = read_wire_varint(input);
        let (field, rest) = input.split_at(length);
        *input = rest;
        field
    }

    /// Takes the opener out of `sealed`, as the Swift wrapper does, and frees the rest.
    fn take_opener(sealed: *mut OhttpSealed) -> (*mut OhttpOpener, Vec<u8>) {
        assert!(!sealed.is_null());
        let (opener, body) = unsafe {
            let s = &mut *sealed;
            let opener = std::mem::replace(&mut s.opener, ptr::null_mut());
            (opener, slice(s.body, s.body_len).to_vec())
        };
        unsafe { zcashlc_free_ohttp_sealed(sealed) };
        assert!(!opener.is_null());
        (opener, body)
    }

    fn complete(
        opener: *mut OhttpOpener,
        status: u16,
        body: &[u8],
        attempt: u32,
    ) -> *mut OhttpOutcome {
        unsafe {
            zcashlc_ohttp_complete(
                IOS,
                opener,
                status,
                ptr::null(),
                body.as_ptr(),
                body.len(),
                attempt,
            )
        }
    }

    fn detail(outcome: &OhttpOutcome) -> String {
        unsafe { CStr::from_ptr(outcome.detail) }
            .to_str()
            .unwrap()
            .to_string()
    }

    /// The string a relay lookup returned, freed, or `None` for null.
    fn taken_string(ptr: *mut c_char) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
        unsafe { zcashlc_string_free(ptr) };
        Some(text)
    }

    fn choose_relay_for(host: &str) -> Option<String> {
        taken_string(unsafe { zcashlc_ohttp_choose_relay_for(host.as_ptr(), host.len()) })
    }

    fn relays_for(host: &str) -> Option<String> {
        taken_string(unsafe { zcashlc_ohttp_relays_for(host.as_ptr(), host.len()) })
    }

    fn stable_relay_for(host: &str) -> Option<String> {
        taken_string(unsafe { zcashlc_ohttp_relay_url_for(host.as_ptr(), host.len()) })
    }

    /// The example configuration with `relay_url` (a list) on testnet.
    fn install_testnet_relays(relay_url: &str) {
        install_for_test(
            OhttpNetworks::new(
                Some(example::config(example::MAINNET)),
                Some(example::config(OhttpConfigParams {
                    relay_url,
                    ..example::TESTNET
                })),
            )
            .expect("relay list"),
        );
    }

    #[test]
    fn a_relay_list_keeps_the_stable_relay_and_spreads_the_choice() {
        let _guard = lock_installed_networks();
        let a = "https://relay-a.list-spread.example/relay";
        let b = "https://relay-b.list-spread.example/gateway";
        install_testnet_relays(&format!("{a},{b}"));
        let host = example::TESTNET.gateway_host;

        assert_eq!(stable_relay_for(host).as_deref(), Some(a));
        assert_eq!(
            stable_relay_for(&host.to_ascii_uppercase()).as_deref(),
            Some(a)
        );
        assert_eq!(relays_for(host), Some(format!("{a}\n{b}")));

        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let relay = choose_relay_for(host).expect("a gateway");
            assert!(relay == a || relay == b, "{relay}");
            seen.insert(relay);
        }
        assert_eq!(seen.len(), 2, "both relays get a share");

        // A single relay is unchanged: the choice, the stable relay and the list are that relay.
        let mainnet = example::MAINNET.gateway_host;
        for _ in 0..20 {
            assert_eq!(
                choose_relay_for(mainnet).as_deref(),
                Some(example::MAINNET.relay_url)
            );
        }
        assert_eq!(
            relays_for(mainnet).as_deref(),
            Some(example::MAINNET.relay_url)
        );

        zcashlc_clear_last_error();
        assert_eq!(choose_relay_for("unknown.example"), None);
        assert_eq!(relays_for("unknown.example"), None);
        assert_eq!(zcashlc_last_error_length(), 0, "no gateway is not an error");
    }

    #[test]
    fn a_reported_failure_holds_a_relay_out_until_a_later_success() {
        let _guard = lock_installed_networks();
        let a = "https://relay-a.list-hold.example/relay";
        let b = "https://relay-b.list-hold.example/relay";
        install_testnet_relays(&format!("{a},{b}"));
        let host = example::TESTNET.gateway_host;
        // The selector learns the list from a choice.
        choose_relay_for(host).expect("a gateway");

        let sent_at = zcashlc_ohttp_relay_clock_now();
        assert!(unsafe { zcashlc_ohttp_note_relay_failure_of(b.as_ptr(), b.len(), sent_at, 0) });
        for _ in 0..64 {
            assert_eq!(choose_relay_for(host).as_deref(), Some(a), "b is held out");
        }

        // A success of a request sent before the failure does not end the hold.
        assert!(unsafe { zcashlc_ohttp_note_relay_success_of(b.as_ptr(), b.len(), 0, 0) });
        for _ in 0..64 {
            assert_eq!(
                choose_relay_for(host).as_deref(),
                Some(a),
                "b is still held out"
            );
        }

        let later = zcashlc_ohttp_relay_clock_now();
        assert!(later >= sent_at, "the relay clock is monotonic");
        assert!(unsafe { zcashlc_ohttp_note_relay_success_of(b.as_ptr(), b.len(), later, 0) });
        assert!(
            (0..200).any(|_| choose_relay_for(host).as_deref() == Some(b)),
            "b is back in the choice"
        );
    }

    fn choose_relay_with_probe(host: &str, excluded: &str) -> Option<(String, u64)> {
        let mut probe = u64::MAX;
        let relay = taken_string(unsafe {
            zcashlc_ohttp_choose_relay_for_where(
                host.as_ptr(),
                host.len(),
                excluded.as_ptr(),
                excluded.len(),
                &mut probe,
            )
        });
        if relay.is_none() {
            assert_eq!(probe, 0, "no choice, no probe");
        }
        relay.map(|relay| (relay, probe))
    }

    fn choose_relay_for_where(host: &str, excluded: &str) -> Option<String> {
        choose_relay_with_probe(host, excluded).map(|(relay, _)| relay)
    }

    #[test]
    fn an_excluded_relay_is_never_chosen_and_none_left_is_no_choice() {
        let _guard = lock_installed_networks();
        let a = "https://relay-a.list-where.example/relay";
        let b = "https://relay-b.list-where.example/relay";
        install_testnet_relays(&format!("{a},{b}"));
        let host = example::TESTNET.gateway_host;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..100 {
            seen.insert(choose_relay_for_where(host, "").expect("a relay"));
        }
        assert_eq!(seen.len(), 2, "nothing excluded: both relays get a share");
        for _ in 0..64 {
            assert_eq!(choose_relay_for_where(host, b).as_deref(), Some(a));
        }
        zcashlc_clear_last_error();
        assert_eq!(choose_relay_for_where(host, &format!("{a}\n{b}")), None);
        assert_eq!(choose_relay_for_where("unknown.example", ""), None);
        assert_eq!(
            zcashlc_last_error_length(),
            0,
            "no relay to take it is not an error"
        );
        let bad = [0xff_u8];
        let mut probe = 7;
        assert!(
            unsafe {
                zcashlc_ohttp_choose_relay_for_where(
                    host.as_ptr(),
                    host.len(),
                    bad.as_ptr(),
                    1,
                    &mut probe,
                )
            }
            .is_null()
        );
        assert_eq!(probe, 0);
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
    }

    #[test]
    fn an_excluded_held_relay_is_never_chosen_and_an_answer_changes_nothing() {
        let _guard = lock_installed_networks();
        let a = "https://relay-a.list-probe.example/relay";
        let b = "https://relay-b.list-probe.example/relay";
        install_testnet_relays(&format!("{a},{b}"));
        let host = example::TESTNET.gateway_host;
        choose_relay_for(host).expect("a gateway");
        // b failed and is held; while it is excluded, it is never chosen. (That it never takes the
        // probe after its hold is the crate's to test: it needs the hold to end, simulated time.)
        assert!(unsafe {
            zcashlc_ohttp_note_relay_failure_of(
                b.as_ptr(),
                b.len(),
                zcashlc_ohttp_relay_clock_now(),
                0,
            )
        });
        for _ in 0..32 {
            assert_eq!(choose_relay_for_where(host, b).as_deref(), Some(a));
        }
        // An answered refusal is neutral: reported, it changes nothing of the choice.
        assert!(unsafe { zcashlc_ohttp_note_relay_answered_of(a.as_ptr(), a.len(), 0) });
        assert_eq!(choose_relay_for_where(host, b).as_deref(), Some(a));
        let bad = [0xff_u8];
        zcashlc_clear_last_error();
        assert!(!unsafe { zcashlc_ohttp_note_relay_answered_of(bad.as_ptr(), 1, 0) });
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
    }

    /// Whether `relay` is held out of the core's choice now: never chosen in 64 draws while the
    /// other relay of its list is available.
    fn held(host: &str, relay: &str) -> bool {
        (0..64).all(|_| choose_relay_for(host).as_deref() != Some(relay))
    }

    #[test]
    fn the_report_wrappers_pass_the_probe_token_through() {
        let _guard = lock_installed_networks();
        let a = "https://relay-a.list-wrapper.example/relay";
        let b = "https://relay-b.list-wrapper.example/relay";
        install_testnet_relays(&format!("{a},{b}"));
        let host = example::TESTNET.gateway_host;
        choose_relay_for(host).expect("a gateway");
        let stale: u64 = 0x8000_0000_dead_beef;

        assert!(unsafe {
            zcashlc_ohttp_note_relay_failure_of(
                b.as_ptr(),
                b.len(),
                zcashlc_ohttp_relay_clock_now(),
                0,
            )
        });
        assert!(held(host, b), "the failure holds b");

        // A success carrying a token that is not b's current probe ends nothing: a wrapper
        // that dropped the token (reporting NONE) would release b here.
        assert!(unsafe {
            zcashlc_ohttp_note_relay_success_of(
                b.as_ptr(),
                b.len(),
                zcashlc_ohttp_relay_clock_now(),
                stale,
            )
        });
        assert!(held(host, b), "a stale token's success leaves the hold");

        // An answer with that token is no report of b's probe either.
        assert!(unsafe { zcashlc_ohttp_note_relay_answered_of(b.as_ptr(), b.len(), stale) });
        assert!(held(host, b), "a stale token's answer changes nothing");

        // A failure with a stale token still counts as a failure (the crate's rule): b stays held.
        assert!(unsafe {
            zcashlc_ohttp_note_relay_failure_of(
                b.as_ptr(),
                b.len(),
                zcashlc_ohttp_relay_clock_now(),
                stale,
            )
        });
        assert!(held(host, b));

        // The success of a request that was no probe (token 0) releases it.
        assert!(unsafe {
            zcashlc_ohttp_note_relay_success_of(
                b.as_ptr(),
                b.len(),
                zcashlc_ohttp_relay_clock_now(),
                0,
            )
        });
        assert!(
            (0..200).any(|_| choose_relay_for(host).as_deref() == Some(b)),
            "the NONE success released b"
        );
    }

    #[test]
    fn a_choice_without_a_probe_gives_none_and_a_token_survives_the_round_trip() {
        let _guard = lock_installed_networks();
        let a = "https://relay-a.list-token.example/relay";
        let b = "https://relay-b.list-token.example/relay";
        install_testnet_relays(&format!("{a},{b}"));
        let host = example::TESTNET.gateway_host;
        // No relay is held: no choice is a probe, so each gives NONE.
        for _ in 0..32 {
            let (_, probe) = choose_relay_with_probe(host, "").expect("a relay");
            assert_eq!(probe, RelayProbe::NONE.to_raw());
        }
        // Whatever bits a choice hands out come back as the same token.
        for raw in [0, 1, 0x8000_0000_0000_0001, u64::MAX] {
            assert_eq!(RelayProbe::from_raw(raw).to_raw(), raw);
        }
        // Reports take the token as given, NONE included.
        assert!(unsafe { zcashlc_ohttp_note_relay_answered_of(a.as_ptr(), a.len(), 0) });
        assert!(unsafe {
            zcashlc_ohttp_note_relay_success_of(
                a.as_ptr(),
                a.len(),
                zcashlc_ohttp_relay_clock_now(),
                0,
            )
        });
    }

    #[test]
    fn the_statuses_a_relay_answered() {
        for status in [400, 409, 413, 415, 422, 426] {
            assert!(zcashlc_ohttp_relay_status_answered(status), "{status}");
            assert!(!zcashlc_ohttp_relay_status_fails_over(status), "{status}");
        }
        for status in [200, 401, 404, 429, 500, 503] {
            assert!(!zcashlc_ohttp_relay_status_answered(status), "{status}");
        }
    }

    #[test]
    fn a_paused_relay_is_not_chosen_while_another_is_not() {
        let _guard = lock_installed_networks();
        let a = "https://relay-a.list-pause.example/relay";
        let b = "https://relay-b.list-pause.example/relay";
        install_testnet_relays(&format!("{a},{b}"));
        let host = example::TESTNET.gateway_host;
        assert!(unsafe { zcashlc_ohttp_note_relay_pause(b.as_ptr(), b.len(), 60_000) });
        for _ in 0..64 {
            assert_eq!(choose_relay_for(host).as_deref(), Some(a), "b is paused");
        }
        let bad = [0xff_u8];
        zcashlc_clear_last_error();
        assert!(!unsafe { zcashlc_ohttp_note_relay_pause(bad.as_ptr(), bad.len(), 1) });
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
    }

    #[test]
    fn a_report_refuses_a_relay_url_that_is_not_utf8() {
        let bad = [0xff_u8, 0xfe];
        zcashlc_clear_last_error();
        assert!(!unsafe { zcashlc_ohttp_note_relay_failure_of(bad.as_ptr(), bad.len(), 0, 0) });
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
        assert!(!unsafe { zcashlc_ohttp_note_relay_success_of(bad.as_ptr(), bad.len(), 0, 0) });
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
        // A reading ahead of the clock is taken as now, not as an instant to come.
        let ok = "https://relay.list-ahead.example/relay";
        assert!(unsafe { zcashlc_ohttp_note_relay_failure_of(ok.as_ptr(), ok.len(), u64::MAX, 0) });
    }

    #[test]
    fn the_statuses_that_fail_a_relay_over() {
        for status in [301, 302, 401, 403, 404, 405, 407, 421, 429, 500, 502, 503] {
            assert!(zcashlc_ohttp_relay_status_fails_over(status), "{status}");
        }
        for status in [200, 400, 409, 413, 422, 426] {
            assert!(!zcashlc_ohttp_relay_status_fails_over(status), "{status}");
        }
    }

    #[test]
    fn profile_info_is_the_ios_profile() {
        let info = zcashlc_ohttp_profile_info(IOS);
        assert!(!info.is_null());
        {
            let info = unsafe { &*info };
            let post =
                unpack_fields(unsafe { slice(info.post_headers, info.post_headers_len) }).unwrap();
            let post: Vec<(String, String)> = post
                .into_iter()
                .map(|(n, v)| (String::from_utf8(n).unwrap(), String::from_utf8(v).unwrap()))
                .collect();
            assert_eq!(
                post,
                vec![
                    (
                        "Content-Type".to_string(),
                        CONTENT_TYPE_CHUNKED_REQ.to_string()
                    ),
                    ("Accept".to_string(), CONTENT_TYPE_CHUNKED_RES.to_string()),
                    ("Accept-Encoding".to_string(), "identity".to_string()),
                    ("Accept-Language".to_string(), "en".to_string()),
                    ("User-Agent".to_string(), "zodl-ohttp/1".to_string()),
                ]
            );
            let fetch =
                unpack_fields(unsafe { slice(info.key_fetch_headers, info.key_fetch_headers_len) })
                    .unwrap();
            assert_eq!(
                fetch,
                vec![
                    (b"Accept".to_vec(), b"application/json".to_vec()),
                    (b"Accept-Encoding".to_vec(), b"identity".to_vec()),
                    (b"Accept-Language".to_vec(), b"en".to_vec()),
                    (b"User-Agent".to_vec(), b"zodl-ohttp/1".to_vec()),
                ]
            );
            assert_eq!(info.cache_refresh_margin_secs, 0);
            assert!(info.drop_before_refetch);
            assert!(!info.trace_on_key_fetch);
        }
        unsafe { zcashlc_free_ohttp_profile_info(info) };
    }

    #[test]
    fn an_unknown_profile_is_an_error() {
        zcashlc_clear_last_error();
        assert!(zcashlc_ohttp_profile_info(99).is_null());
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
    }

    #[test]
    fn the_signed_config_url_replaces_the_relay_suffix_and_does_not_trim_a_slash() {
        for (relay, expected) in [
            (
                "https://relay.example/relay",
                "https://relay.example/ohttp-configs/signed",
            ),
            (
                "https://relay.example/relay/",
                "https://relay.example/relay//ohttp-configs/signed",
            ),
            (
                "https://relay.example",
                "https://relay.example/ohttp-configs/signed",
            ),
        ] {
            let url = unsafe { zcashlc_ohttp_signed_config_url(IOS, relay.as_ptr(), relay.len()) };
            assert!(!url.is_null());
            assert_eq!(unsafe { CStr::from_ptr(url) }.to_str().unwrap(), expected);
            unsafe { zcashlc_string_free(url) };
        }
    }

    #[test]
    fn a_bad_envelope_is_an_error() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());
        let host = example::TESTNET.gateway_host;
        for json in [&b"not json"[..], b"{}", b""] {
            zcashlc_clear_last_error();
            let key = unsafe {
                zcashlc_ohttp_verify_key_config(
                    IOS,
                    host.as_ptr(),
                    host.len(),
                    json.as_ptr(),
                    json.len(),
                    1_700_000_000,
                )
            };
            assert!(key.is_null());
            assert!(zcashlc_last_error_length() > 0);
        }
        zcashlc_clear_last_error();
    }

    #[test]
    fn every_attempt_is_sealed_afresh() {
        let key = gateway_key();
        let (first, first_body) = take_opener(seal(b"/x", &key));
        let (second, second_body) = take_opener(seal(b"/x", &key));
        // The gateway key id leads the message; the ephemeral key and the ciphertext differ.
        assert_eq!(first_body[0], 7);
        assert_eq!(second_body[0], 7);
        assert_ne!(first_body, second_body);
        unsafe {
            zcashlc_ohttp_opener_free(first);
            zcashlc_ohttp_opener_free(second);
        }
    }

    #[test]
    fn encapsulate_refuses_a_malformed_key_and_a_malformed_header_list() {
        zcashlc_clear_last_error();
        assert!(
            unsafe {
                zcashlc_ohttp_encapsulate(
                    IOS,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ohttp_pq::SUITE_UNPINNED,
                    u8::MAX,
                )
            }
            .is_null()
        );
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();

        let key = gateway_key();
        let truncated = [0, 0, 0, 9, b'x'];
        assert!(
            unsafe {
                zcashlc_ohttp_encapsulate(
                    IOS,
                    key.as_ptr(),
                    key.len(),
                    b"GET".as_ptr(),
                    3,
                    b"https".as_ptr(),
                    5,
                    b"gateway.example".as_ptr(),
                    15,
                    b"/".as_ptr(),
                    1,
                    truncated.as_ptr(),
                    truncated.len(),
                    ptr::null(),
                    0,
                    ohttp_pq::SUITE_UNPINNED,
                    u8::MAX,
                )
            }
            .is_null()
        );
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
    }

    #[test]
    fn an_outer_400_or_422_drops_the_key_whatever_the_body_and_shows_no_body_text() {
        let key = gateway_key();
        for status in [400, 422] {
            let (opener, _) = take_opener(seal(b"/x", &key));
            let outcome = complete(opener, status, b"anything", 0);
            assert!(!outcome.is_null());
            let outcome_ref = unsafe { &*outcome };
            assert_eq!(outcome_ref.kind, OUTCOME_REFETCH_KEY);
            assert_eq!(outcome_ref.status, status, "the refusal carries its status");
            unsafe { zcashlc_free_ohttp_outcome(outcome) };

            // For a caller that still posted once more, the second one is refused.
            let (opener, _) = take_opener(seal(b"/x", &key));
            let outcome = complete(opener, status, b"still no", 1);
            assert!(!outcome.is_null());
            let outcome_ref = unsafe { &*outcome };
            assert_eq!(outcome_ref.kind, OUTCOME_REFUSED);
            assert_eq!(outcome_ref.status, status);
            assert_eq!(detail(outcome_ref), "<8 bytes>", "the size, never the text");
            unsafe { zcashlc_free_ohttp_outcome(outcome) };
        }
    }

    #[test]
    fn a_409_is_never_retried_and_the_detail_is_the_size_of_the_window() {
        let key = gateway_key();
        let (opener, _) = take_opener(seal(b"/x", &key));
        let body = vec![b'a'; 300];
        let outcome = complete(opener, 409, &body, 0);
        assert!(!outcome.is_null());
        let outcome_ref = unsafe { &*outcome };
        assert_eq!(outcome_ref.kind, OUTCOME_REFUSED);
        assert_eq!(outcome_ref.status, 409);
        // The iOS profile reads the first 200 bytes of a refusal and shows only their count.
        assert_eq!(detail(outcome_ref), "<200 bytes>");
        assert!(detail(outcome_ref).len() <= MAX_REFUSED_DETAIL_CHARS);
        unsafe { zcashlc_free_ohttp_outcome(outcome) };

        // An empty refusal has an empty detail.
        let (opener, _) = take_opener(seal(b"/x", &key));
        let outcome = complete(opener, 409, b"", 0);
        assert!(!outcome.is_null());
        assert_eq!(detail(unsafe { &*outcome }), "");
        unsafe { zcashlc_free_ohttp_outcome(outcome) };
    }

    #[test]
    fn a_sealed_answer_that_does_not_open_is_an_error_and_the_opener_is_consumed() {
        let key = gateway_key();
        for body in [vec![], vec![0u8; 31], vec![0u8; 64]] {
            zcashlc_clear_last_error();
            let (opener, _) = take_opener(seal(b"/x", &key));
            let outcome = complete(opener, 200, &body, 0);
            assert!(outcome.is_null());
            assert!(zcashlc_last_error_length() > 0);
        }
        zcashlc_clear_last_error();
    }

    #[test]
    fn a_request_over_the_cap_is_too_large_before_it_is_sealed() {
        use zodl_ohttp_client::Limits;

        zcashlc_clear_last_error();
        let key = gateway_key();
        let body = vec![0u8; 10 * 1024 * 1024];
        let headers = pack_fields(&[(b"x-test".to_vec(), b"1".to_vec())]).unwrap();
        let sealed = unsafe {
            zcashlc_ohttp_encapsulate(
                IOS,
                key.as_ptr(),
                key.len(),
                b"POST".as_ptr(),
                4,
                b"https".as_ptr(),
                5,
                b"gateway.example".as_ptr(),
                15,
                b"/large".as_ptr(),
                6,
                headers.as_ptr(),
                headers.len(),
                body.as_ptr(),
                body.len(),
                ohttp_pq::SUITE_UNPINNED,
                u8::MAX,
            )
        };
        assert!(sealed.is_null());
        assert!(zcashlc_last_error_length() > 0);
        assert_eq!(Limits::IOS.max_sealed_request_bytes, Some(10 * 1024 * 1024));
        zcashlc_clear_last_error();
    }

    #[test]
    fn only_a_200_is_read_as_a_sealed_stream() {
        let sealed = |status, attempt| unsafe {
            zcashlc_ohttp_answer_is_sealed(IOS, status, ptr::null(), attempt)
        };
        assert_eq!(sealed(200, 0), 1);
        assert_eq!(sealed(200, 1), 1);
        for status in [204, 400, 409, 422, 429, 503] {
            assert_eq!(sealed(status, 0), 0, "status {status}");
            assert_eq!(sealed(status, 1), 0, "status {status}");
        }
        zcashlc_clear_last_error();
        assert_eq!(
            unsafe { zcashlc_ohttp_answer_is_sealed(99, 200, ptr::null(), 0) },
            -1
        );
        zcashlc_clear_last_error();
    }

    #[test]
    fn a_stream_decoder_consumes_the_opener_and_waits_for_whole_chunks() {
        let key = gateway_key();
        let (opener, _) = take_opener(seal(b"/x", &key));
        let decoder = unsafe { zcashlc_ohttp_stream_decoder(opener) };
        assert!(!decoder.is_null());

        // Less than the response nonce: nothing to decode yet.
        let partial = [0u8; 8];
        let events = unsafe { zcashlc_ohttp_stream_push(decoder, partial.as_ptr(), partial.len()) };
        assert!(!events.is_null());
        {
            let events = unsafe { &*events };
            assert_eq!(events.status, 0);
            assert_eq!(events.body_len, 0);
            assert!(!events.has_trailers);
            assert!(!events.end);
        }
        unsafe { zcashlc_free_ohttp_stream_events(events) };

        // The answer ends before its final chunk: truncated, a transport failure.
        zcashlc_clear_last_error();
        assert!(unsafe { zcashlc_ohttp_stream_finish(decoder) }.is_null());
        assert_eq!(zcashlc_ohttp_last_failure_kind(), 2);
        assert!(
            last_error_message().starts_with("the gateway's answer ended before its final chunk")
        );
        zcashlc_clear_last_error();
        unsafe { zcashlc_ohttp_stream_decoder_free(decoder) };
    }

    #[test]
    fn a_chunk_that_does_not_open_fails_the_stream() {
        let key = gateway_key();
        let (opener, _) = take_opener(seal(b"/x", &key));
        let decoder = unsafe { zcashlc_ohttp_stream_decoder(opener) };
        assert!(!decoder.is_null());

        // An authentication failure (INTERNAL on the Swift side), not a sealing one.
        let wire = tampered_non_final_chunk();
        zcashlc_clear_last_error();
        let events = unsafe { zcashlc_ohttp_stream_push(decoder, wire.as_ptr(), wire.len()) };
        assert!(events.is_null());
        assert_eq!(zcashlc_ohttp_last_failure_kind(), 4);
        assert_eq!(last_error_message(), "the gateway's answer does not open");
        zcashlc_clear_last_error();
        unsafe { zcashlc_ohttp_stream_decoder_free(decoder) };
    }

    #[test]
    fn a_whole_answer_with_a_non_final_chunk_that_does_not_open_is_an_authentication_failure() {
        let key = gateway_key();
        let (opener, _) = take_opener(seal(b"/x", &key));
        let mut wire = tampered_non_final_chunk();
        wire.push(0);
        wire.extend_from_slice(&[0u8; 16]);
        zcashlc_clear_last_error();
        assert!(complete(opener, 200, &wire, 0).is_null());
        assert_eq!(zcashlc_ohttp_last_failure_kind(), 4);
        assert_eq!(last_error_message(), "the gateway's answer does not open");
        zcashlc_clear_last_error();
    }

    #[test]
    fn a_missing_decoder_is_an_error() {
        zcashlc_clear_last_error();
        assert!(unsafe { zcashlc_ohttp_stream_decoder(ptr::null_mut()) }.is_null());
        assert!(unsafe { zcashlc_ohttp_stream_push(ptr::null_mut(), ptr::null(), 0) }.is_null());
        assert!(unsafe { zcashlc_ohttp_stream_finish(ptr::null_mut()) }.is_null());
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
        unsafe {
            zcashlc_free_ohttp_stream_events(ptr::null_mut());
            zcashlc_ohttp_stream_decoder_free(ptr::null_mut());
        }
    }

    #[test]
    fn a_missing_opener_is_an_error() {
        zcashlc_clear_last_error();
        assert!(complete(ptr::null_mut(), 200, b"", 0).is_null());
        assert!(zcashlc_last_error_length() > 0);
        zcashlc_clear_last_error();
    }

    #[test]
    fn the_doh_query_urls_follow_the_resolver_order_and_the_network() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());
        assert_eq!(zcashlc_ohttp_doh_resolver_count(), 2);
        for (host, name) in [
            (
                example::MAINNET.gateway_host,
                example::MAINNET.keys_dns_name,
            ),
            (
                example::TESTNET.gateway_host,
                example::TESTNET.keys_dns_name,
            ),
        ] {
            let urls: Vec<String> = (0..2)
                .map(|index| {
                    let url =
                        unsafe { zcashlc_ohttp_doh_query_url(index, host.as_ptr(), host.len()) };
                    assert!(!url.is_null());
                    let text = unsafe { CStr::from_ptr(url) }.to_str().unwrap().to_owned();
                    unsafe { zcashlc_string_free(url) };
                    text
                })
                .collect();
            assert_eq!(
                urls[0],
                format!("https://cloudflare-dns.com/dns-query?name={name}&type=TXT")
            );
            assert_eq!(
                urls[1],
                format!(
                    "https://dns.google/resolve?name={name}&type=TXT&edns_client_subnet=0.0.0.0/0"
                )
            );
        }
    }

    #[test]
    fn a_doh_query_url_needs_a_known_gateway_and_an_existing_resolver() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());
        let host = "cmc.zodl.com";
        zcashlc_clear_last_error();
        assert!(unsafe { zcashlc_ohttp_doh_query_url(0, host.as_ptr(), host.len()) }.is_null());
        assert!(last_error_message().contains("no OHTTP network configured"));
        let host = example::MAINNET.gateway_host;
        zcashlc_clear_last_error();
        assert!(unsafe { zcashlc_ohttp_doh_query_url(2, host.as_ptr(), host.len()) }.is_null());
        assert!(last_error_message().contains("no DoH resolver 2"));
        zcashlc_clear_last_error();
    }

    /// The DoH JSON answer `name` with the TXT value `data`.
    fn doh_json(name: &str, data: &str) -> String {
        format!(
            r#"{{"Status":0,"Answer":[{{"name":"{name}","type":16,"TTL":300,"data":"{data}"}}]}}"#
        )
    }

    #[test]
    fn the_envelope_of_a_doh_answer_is_extracted_for_the_gateway_network() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());
        let host = example::TESTNET.gateway_host;
        // "hello world" in two quoted strings, as the record is published.
        let body = doh_json(
            example::TESTNET.keys_dns_name,
            r#"\"aGVsbG8g\" \"d29ybGQ=\""#,
        );
        let mut len = 0usize;
        let envelope = unsafe {
            zcashlc_ohttp_envelope_from_doh_json(
                body.as_ptr(),
                body.len(),
                host.as_ptr(),
                host.len(),
                &mut len,
            )
        };
        assert!(!envelope.is_null());
        assert_eq!(unsafe { slice(envelope, len) }, b"hello world");
        unsafe { zcashlc_ohttp_free_bytes(envelope, len) };
    }

    #[test]
    fn a_doh_answer_for_another_name_or_an_unknown_gateway_is_refused() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());
        for (host, name, error) in [
            (
                example::MAINNET.gateway_host,
                example::MAINNET.keys_dns_name,
                "DoH response",
            ),
            (
                example::TESTNET.gateway_host,
                example::TESTNET.keys_dns_name,
                "DoH response",
            ),
            (
                "gateway.example",
                "keys.example",
                "no OHTTP network configured",
            ),
        ] {
            let unmatched_name = format!("unmatched.{name}");
            let body = doh_json(&unmatched_name, "aGVsbG8gd29ybGQ=");
            zcashlc_clear_last_error();
            let mut len = 0usize;
            let envelope = unsafe {
                zcashlc_ohttp_envelope_from_doh_json(
                    body.as_ptr(),
                    body.len(),
                    host.as_ptr(),
                    host.len(),
                    &mut len,
                )
            };
            assert!(envelope.is_null(), "{host}");
            assert!(last_error_message().contains(error), "{host}");
        }
        zcashlc_clear_last_error();
        unsafe { zcashlc_ohttp_free_bytes(ptr::null_mut(), 0) };
    }
    // Build a cryptographically authenticated non-final response chunk from the real request.
    // The final chunk is deliberately absent; the business decoder must still reject the response.
    fn authenticated_rejection(status: u16) -> (*mut OhttpOpener, Vec<u8>) {
        // Indeterminate-length BHTTP response, final status, Retry-After header, end of headers.
        let mut head = vec![3, 0x40 | ((status >> 8) as u8), status as u8, 11];
        head.extend_from_slice(b"retry-after");
        head.extend_from_slice(&[3, b'1', b'2', b'0']);
        if status == 429 {
            head.push(7);
            head.extend_from_slice(b"padding");
            head.extend_from_slice(&[0x40, 70]);
            head.extend_from_slice(&[b'x'; 70]);
        }
        head.push(0);
        authenticated_response(head)
    }

    fn authenticated_response(head: Vec<u8>) -> (*mut OhttpOpener, Vec<u8>) {
        use aes_gcm::{
            Aes128Gcm, Nonce,
            aead::{Aead, KeyInit},
        };
        use hpke::{Deserializable, Kem, Serializable};
        type KemType = hpke::kem::X25519HkdfSha256;
        let (private, public) = KemType::derive_keypair(&[42; 32]);
        let mut key = [0; 33];
        key[0] = 7;
        key[1..].copy_from_slice(&public.to_bytes());
        let (opener, request) = take_opener(seal(b"/rejected", &key));
        let enc = <KemType as Kem>::EncappedKey::from_bytes(&request[7..39]).unwrap();
        let mut info = b"message/bhttp chunked request\0".to_vec();
        info.extend_from_slice(&request[..7]);
        let context =
            hpke::setup_receiver::<hpke::aead::AesGcm128, hpke::kdf::HkdfSha256, KemType>(
                &hpke::OpModeR::Base,
                &private,
                &enc,
                &info,
            )
            .unwrap();
        let mut secret = [0; 16];
        context
            .export(b"message/bhttp chunked response", &mut secret)
            .unwrap();
        let nonce = [3; 16];
        let mut salt = request[7..39].to_vec();
        salt.extend_from_slice(&nonce);
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &secret);
        let mut key = [0; 16];
        let mut iv = [0; 12];
        hkdf.expand(b"key", &mut key).unwrap();
        hkdf.expand(b"nonce", &mut iv).unwrap();
        let head = head;
        let sealed = Aes128Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(Nonce::from_slice(&iv), head.as_slice())
            .unwrap();
        assert!(sealed.len() < 16384);
        let mut response = nonce.to_vec();
        if sealed.len() >= 64 {
            response.push(0x40 | (sealed.len() >> 8) as u8);
        }
        response.push(sealed.len() as u8);
        response.extend_from_slice(&sealed);
        (opener, response)
    }

    fn grpc_response(
        status: Option<&str>,
        trailers: Option<&str>,
        media: &str,
    ) -> (*mut OhttpOpener, Vec<u8>) {
        fn field(head: &mut Vec<u8>, name: &str, value: &str) {
            head.push(name.len() as u8);
            head.extend_from_slice(name.as_bytes());
            head.push(value.len() as u8);
            head.extend_from_slice(value.as_bytes());
        }
        let mut head = vec![3, 0x40, 200];
        field(&mut head, "content-type", media);
        if let Some(status) = status {
            field(&mut head, "grpc-status", status);
        }
        head.push(0);
        if let Some(status) = trailers {
            head.push(0); // End of indeterminate body.
            field(&mut head, "grpc-status", status);
            head.push(0); // End of trailers.
        }
        authenticated_response(head)
    }

    #[test]
    fn authenticated_grpc_rejection_survives_missing_final_chunk() {
        for (status, media, expected) in [
            (Some("7"), "application/grpc", 7),
            (Some("16"), "application/grpc+proto", 16),
            (Some("14"), "application/grpc; charset=utf-8", 14),
            (Some("0"), "application/grpc", 0),
            (None, "application/grpc", -1),
            (Some("17"), "application/grpc", -1),
            (Some("-1"), "application/grpc", -1),
            (Some("07"), "application/grpc", -1),
            (Some("bad"), "application/grpc", -1),
            (Some("7"), "text/plain", -1),
        ] {
            let (opener, wire) = grpc_response(status, None, media);
            let result = unsafe {
                zcashlc_ohttp_complete(IOS, opener, 200, ptr::null(), wire.as_ptr(), wire.len(), 0)
            };
            assert!(result.is_null());
            assert_eq!(zcashlc_ohttp_last_decode_outcome().kind, 2);
            assert_eq!(
                zcashlc_ohttp_last_grpc_status(),
                expected,
                "{status:?} {media}"
            );
            assert_eq!(std::mem::size_of::<FfiOhttpDecodeOutcome>(), 16);
        }
        for split in [0, 1, 16, 17, 35] {
            let (opener, mut wire) = grpc_response(Some("7"), None, "application/grpc");
            wire.extend_from_slice(&[17u8; 18]);
            let decoder = unsafe { zcashlc_ohttp_stream_decoder(opener) };
            let events = unsafe { zcashlc_ohttp_stream_push(decoder, wire.as_ptr(), split) };
            assert!(!events.is_null());
            unsafe { zcashlc_free_ohttp_stream_events(events) };
            assert!(
                unsafe {
                    zcashlc_ohttp_stream_push(decoder, wire[split..].as_ptr(), wire.len() - split)
                }
                .is_null()
            );
            assert_eq!(zcashlc_ohttp_last_grpc_status(), 7);
            unsafe { zcashlc_ohttp_stream_decoder_free(decoder) };
        }
    }

    #[test]
    fn authenticated_grpc_metadata_preserves_trailer_precedence() {
        for (trailer, expected) in [("16", 16), ("14", 14), ("0", 0), ("bad", -1), ("17", -1)] {
            let (opener, wire) = grpc_response(Some("7"), Some(trailer), "application/grpc");
            let decoder = unsafe { zcashlc_ohttp_stream_decoder(opener) };
            let events = unsafe { zcashlc_ohttp_stream_push(decoder, wire.as_ptr(), wire.len()) };
            assert!(!events.is_null());
            unsafe { zcashlc_free_ohttp_stream_events(events) };
            assert_eq!(zcashlc_ohttp_last_grpc_status(), expected);
            assert!(unsafe { zcashlc_ohttp_stream_finish(decoder) }.is_null());
            assert_eq!(zcashlc_ohttp_last_grpc_status(), expected);
            unsafe { zcashlc_ohttp_stream_decoder_free(decoder) };
        }
    }

    #[test]
    fn grpc_metadata_isolated_across_decoders_and_threads() {
        let (opener, wire) = grpc_response(Some("7"), None, "application/grpc");
        let first = unsafe { zcashlc_ohttp_stream_decoder(opener) };
        let events = unsafe { zcashlc_ohttp_stream_push(first, wire.as_ptr(), wire.len()) };
        assert!(!events.is_null());
        unsafe { zcashlc_free_ohttp_stream_events(events) };
        assert_eq!(zcashlc_ohttp_last_grpc_status(), 7);
        assert_eq!(
            std::thread::spawn(|| zcashlc_ohttp_last_grpc_status())
                .join()
                .unwrap(),
            -1
        );
        let (opener, mut wire) = grpc_response(Some("16"), None, "application/grpc");
        let second = unsafe { zcashlc_ohttp_stream_decoder(opener) };
        wire[20] ^= 1;
        assert!(unsafe { zcashlc_ohttp_stream_push(second, wire.as_ptr(), wire.len()) }.is_null());
        assert_eq!(zcashlc_ohttp_last_grpc_status(), -1);
        assert!(unsafe { zcashlc_ohttp_stream_finish(first) }.is_null());
        assert_eq!(zcashlc_ohttp_last_grpc_status(), 7);
        unsafe {
            zcashlc_ohttp_stream_decoder_free(first);
            zcashlc_ohttp_stream_decoder_free(second);
        }
        assert!(unsafe { zcashlc_ohttp_stream_finish(ptr::null_mut()) }.is_null());
        assert_eq!(zcashlc_ohttp_last_grpc_status(), -1);
        assert!(
            unsafe {
                zcashlc_ohttp_complete(IOS, ptr::null_mut(), 200, ptr::null(), ptr::null(), 0, 0)
            }
            .is_null()
        );
        assert_eq!(zcashlc_ohttp_last_grpc_status(), -1);
    }

    #[test]
    fn authenticated_unary_rejection_survives_missing_final_chunk() {
        for status in [403, 429, 503] {
            let (opener, wire) = authenticated_rejection(status);
            let before = slipstream_core::transport_health::monotonic_time_nanoseconds();
            let result = unsafe {
                zcashlc_ohttp_complete(IOS, opener, 200, ptr::null(), wire.as_ptr(), wire.len(), 0)
            };
            assert!(result.is_null());
            assert!(
                last_error_message()
                    .starts_with("the gateway's answer ended before its final chunk")
            );
            let outcome = zcashlc_ohttp_last_decode_outcome();
            assert_eq!(outcome.kind, 2);
            assert_eq!(outcome.http_status, status);
            if status == 429 {
                assert!(outcome.retry_not_before_ns >= before + 120_000_000_000);
                assert!(
                    outcome.retry_not_before_ns
                        <= slipstream_core::transport_health::monotonic_time_nanoseconds()
                            + 120_000_000_000
                );
            }
        }
    }

    #[test]
    fn authenticated_stream_rejection_survives_later_push_and_finish_failure() {
        for finish in [false, true] {
            let (opener, wire) = authenticated_rejection(429);
            let decoder = unsafe { zcashlc_ohttp_stream_decoder(opener) };
            let events = unsafe { zcashlc_ohttp_stream_push(decoder, wire.as_ptr(), wire.len()) };
            assert!(!events.is_null());
            assert_eq!(unsafe { (*events).status }, 429);
            unsafe { zcashlc_free_ohttp_stream_events(events) };
            let head = zcashlc_ohttp_last_decode_outcome();
            assert_eq!(head.http_status, 429);
            let failed = if finish {
                unsafe { zcashlc_ohttp_stream_finish(decoder) }
            } else {
                let invalid = [17u8; 18];
                unsafe { zcashlc_ohttp_stream_push(decoder, invalid.as_ptr(), invalid.len()) }
            };
            assert!(failed.is_null());
            let outcome = zcashlc_ohttp_last_decode_outcome();
            assert_eq!(outcome.http_status, 429);
            assert_eq!(outcome.retry_not_before_ns, head.retry_not_before_ns);
            unsafe { zcashlc_ohttp_stream_decoder_free(decoder) };
        }
    }

    #[test]
    fn authenticated_metadata_is_equivalent_for_split_and_combined_chunks() {
        for split in [0, 1, 7, 16, 17, 35] {
            let (opener, mut wire) = authenticated_rejection(429);
            wire.extend_from_slice(&[17u8; 18]);
            let decoder = unsafe { zcashlc_ohttp_stream_decoder(opener) };
            let first = unsafe { zcashlc_ohttp_stream_push(decoder, wire.as_ptr(), split) };
            assert!(!first.is_null());
            unsafe { zcashlc_free_ohttp_stream_events(first) };
            let failed = unsafe {
                zcashlc_ohttp_stream_push(decoder, wire[split..].as_ptr(), wire.len() - split)
            };
            assert!(failed.is_null());
            let outcome = zcashlc_ohttp_last_decode_outcome();
            assert_eq!(outcome.http_status, 429);
            assert_eq!(outcome.kind, 4);
            assert!(outcome.retry_not_before_ns > 0);
            unsafe { zcashlc_ohttp_stream_decoder_free(decoder) };
        }
        for wire in [vec![0; 8], [vec![0; 16], vec![255; 8]].concat()] {
            let (opener, _) = authenticated_rejection(403);
            let result = unsafe {
                zcashlc_ohttp_complete(IOS, opener, 200, ptr::null(), wire.as_ptr(), wire.len(), 0)
            };
            assert!(result.is_null());
            assert_eq!(zcashlc_ohttp_last_decode_outcome().http_status, 0);
        }
    }

    #[test]
    fn decode_failure_kind_does_not_leak_across_calls_or_threads() {
        let _ = classified_decode(zodl_ohttp_client::Error::Truncated);
        assert_eq!(zcashlc_ohttp_last_failure_kind(), 2);
        assert_eq!(
            std::thread::spawn(|| zcashlc_ohttp_last_failure_kind())
                .join()
                .unwrap(),
            5
        );
        assert!(unsafe { zcashlc_ohttp_stream_finish(std::ptr::null_mut()) }.is_null());
        assert_eq!(zcashlc_ohttp_last_failure_kind(), 5);
        assert_eq!(zcashlc_ohttp_last_decode_outcome().http_status, 0);
        assert_eq!(
            std::thread::spawn(|| zcashlc_ohttp_last_decode_outcome().http_status)
                .join()
                .unwrap(),
            0
        );
        let _ = classified_decode(zodl_ohttp_client::Error::TooLarge { max: 1 });
        assert_eq!(zcashlc_ohttp_last_failure_kind(), 4);
        let _ = classified_decode(zodl_ohttp_client::Error::KeyConfig("invalid".into()));
        assert_eq!(zcashlc_ohttp_last_failure_kind(), 3);
    }

    /// The relay weights test vector of `zodl-ohttp-client` (its
    /// `docs/relay-weights-test-vector.json` at 2.6.0, copied unchanged).
    fn relay_weights_vector() -> serde_json::Value {
        serde_json::from_str(include_str!("fixtures/relay-weights-test-vector.json"))
            .expect("the relay weights test vector")
    }

    /// A testnet key-configuration envelope carrying [`FIXTURE_ENVELOPE`]'s key document, valid
    /// for an hour on each side of `now`, signed by [`FIXTURE_SIGNING_KEY`]'s published test seed
    /// (`0x22` × 32), with `block` (raw JSON) as its `relay_weights` field. The envelope's
    /// signature does not cover the block.
    fn testnet_envelope_with_relay_weights(now: u64, block: &str) -> Vec<u8> {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        use sha2::Digest as _;
        let base64 = base64::engine::general_purpose::STANDARD;
        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]);
        let public = signer.verifying_key();
        assert_eq!(hex::encode(public.as_bytes()), FIXTURE_SIGNING_KEY);
        let configs = base64
            .decode("ACkBACDNzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3NzQAEAAEAAQ==")
            .unwrap();
        let (not_before, not_after) = (now - 3600, now + 3600);
        let mut message = b"zodl-ohttp-configs-v1\0testnet\0".to_vec();
        message.extend_from_slice(&not_before.to_be_bytes());
        message.extend_from_slice(&not_after.to_be_bytes());
        message.extend_from_slice(&configs);
        let key_id = hex::encode(&sha2::Sha256::digest(public.as_bytes())[..4]);
        format!(
            r#"{{"v":1,"network":"testnet","configs":"{}","not_before":{not_before},"not_after":{not_after},"key_id":"{key_id}","sig":"{}","relay_weights":{block}}}"#,
            base64.encode(&configs),
            base64.encode(signer.sign(&message).to_bytes()),
        )
        .into_bytes()
    }

    /// A signed relay weights block in a real envelope is taken through the FFI the Swift SDK
    /// uses: the configuration installed by `zcashlc_ohttp_configure_v2` and the envelope checked
    /// by `zcashlc_ohttp_verify_key_config`, at the vector's `seq`. Without a key the block is not
    /// taken, and a tampered block is ignored while the envelope still opens.
    #[test]
    fn a_signed_relay_weights_block_is_taken_through_the_ffi() {
        use crate::ohttp_config::{FfiOhttpNetworkConfigV2, zcashlc_ohttp_configure_v2};
        use zodl_ohttp_client::RelayWeightsStatus;

        let vector = relay_weights_vector();
        let field = |name: &str| vector[name].as_str().unwrap().to_owned();
        let now = vector["seq"].as_u64().unwrap();
        let relays = vector["relay_urls_canonical"]
            .as_array()
            .unwrap()
            .iter()
            .map(|url| url.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(",");
        let block = field("block_json");
        let weights_key = field("public_key_hex");
        let _guard = lock_installed_networks();

        let configure = |key: &str| {
            let testnet = example::TESTNET;
            let config = FfiOhttpNetworkConfigV2 {
                gateway_host: testnet.gateway_host.as_ptr(),
                gateway_host_len: testnet.gateway_host.len(),
                relay_url: relays.as_ptr(),
                relay_url_len: relays.len(),
                keys_dns_name: testnet.keys_dns_name.as_ptr(),
                keys_dns_name_len: testnet.keys_dns_name.len(),
                signing_pubkey: FIXTURE_SIGNING_KEY.as_ptr(),
                signing_pubkey_len: FIXTURE_SIGNING_KEY.len(),
                relay_weights_pubkey: key.as_ptr(),
                relay_weights_pubkey_len: key.len(),
            };
            zcashlc_clear_last_error();
            assert!(unsafe { zcashlc_ohttp_configure_v2(std::ptr::null(), &config) });
        };
        let opens = |envelope: &[u8]| {
            let host = example::TESTNET.gateway_host;
            zcashlc_clear_last_error();
            let key = unsafe {
                zcashlc_ohttp_verify_key_config(
                    IOS,
                    host.as_ptr(),
                    host.len(),
                    envelope.as_ptr(),
                    envelope.len(),
                    now,
                )
            };
            let opened = !key.is_null();
            unsafe { zcashlc_free_ohttp_key(key) };
            opened
        };
        let weights_at_seq = || {
            installed_networks()
                .get(Network::Testnet)
                .unwrap()
                .relay_weights_at(now)
        };

        // No relay weights key: the envelope opens and its block is not read.
        configure("");
        assert!(opens(&testnet_envelope_with_relay_weights(now, &block)));
        assert_eq!(weights_at_seq(), RelayWeightsStatus::AppDefaults);

        configure(&weights_key);

        // A tampered block (other weights under the same signature): ignored, and the
        // envelope still opens.
        let tampered = block.replace(r#""weights":[70,30]"#, r#""weights":[30,70]"#);
        assert_ne!(tampered, block);
        assert!(opens(&testnet_envelope_with_relay_weights(now, &tampered)));
        assert_eq!(weights_at_seq(), RelayWeightsStatus::AppDefaults);

        // The signed block: taken, with the vector's block id.
        assert!(opens(&testnet_envelope_with_relay_weights(now, &block)));
        let RelayWeightsStatus::Block(held) = weights_at_seq() else {
            panic!("the signed block was not taken");
        };
        assert_eq!(held.id(), field("block_id"));
        assert_eq!(held.weights(), [70, 30]);
        // The vector's block expired long before the wall clock now: the diagnostic, which reads
        // the clock, shows the app's own shares.
        let id = crate::ohttp_config::zcashlc_ohttp_relay_weights_block_id(true);
        assert!(!id.is_null());
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(id) }.to_bytes(), b"");
        unsafe { crate::zcashlc_string_free(id) };
    }
}
