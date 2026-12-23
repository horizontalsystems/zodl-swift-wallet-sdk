//! Tor support
//!
//! Lightwalletd endpoints whose host is the OHTTP gateway of a network the app configured
//! (`crate::ohttp_config`, matched by `slipstream_core::ohttp::relay_for`) are never dialled here:
//! the gateway refuses plain gRPC, and the Swift `LightWalletOHTTPService` reaches it through its
//! relay (over Tor when Tor is on). A gateway endpoint is refused. With OHTTP off for its network,
//! the same host is a plain server.

pub(crate) mod http;
pub(crate) mod startup;

use std::convert::TryInto;
use std::ops::ControlFlow;
use std::path::Path;
use std::{
    future::Future,
    time::{Duration, Instant},
};

use anyhow::anyhow;
use tonic::transport::{Channel, Uri};
use tor_rtcompat::{PreferredRuntime, ToplevelBlockOn};

use transparent::{
    address::{Script, TransparentAddress},
    bundle::{OutPoint, TxOut},
};
use zcash_client_backend::{
    encoding::AddressCodec as _,
    proto::service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    tor::{Client, DormantMode, Timeouts},
    wallet::WalletTransparentOutput,
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    TxId,
    consensus::{self, BlockHeight},
    value::Zatoshis,
};
use zcash_script::script;
use zodl_ohttp_client::OhttpNetworks;

use crate::ffi;
use crate::ohttp_config::installed_networks;
use crate::pq_history::tor_reply::{
    AddressTransactions, FetchError, HistoryRequest, ReportedHeight, ServerTransaction,
};

/// Connect deadline of the FFI Tor client, per attempt: the Tor stream plus, for TLS endpoints, the
/// handshake. zcash_client_backend's default is 30 s. A healthy circuit connects in a few seconds,
/// so a stuck one is cut sooner and a lightwalletd connect retries on a fresh circuit
/// ([`CONNECT_ATTEMPTS`]).
pub(crate) const TOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Attempts of one lightwalletd connect, each on a fresh isolated circuit and each bounded by
/// [`CONNECT_ATTEMPT_TIMEOUT`]: a connect gives up after at most 2 x 20 s, where a stuck one could
/// take 90 s before (three 30 s connects inside the transport).
pub(crate) const CONNECT_ATTEMPTS: u32 = 2;

/// Deadline of one lightwalletd connect attempt: the client's connect deadline plus a margin for
/// the gRPC channel set-up around it.
pub(crate) const CONNECT_ATTEMPT_TIMEOUT: Duration =
    TOR_CONNECT_TIMEOUT.saturating_add(Duration::from_secs(5));

/// The timeouts of every Tor client the SDK creates: zcash_client_backend's defaults, but for
/// [`TOR_CONNECT_TIMEOUT`]. The response-body deadline stays at the default: the HTTP calls with an
/// explicit deadline read their bodies outside it (`tor_http_get_response`), so a large download is
/// bounded by its own deadline only.
pub(crate) fn client_timeouts() -> Timeouts {
    Timeouts::default().with_connect(TOR_CONNECT_TIMEOUT)
}

/// Why [`with_bounded_retry`] gave up: what its last attempt ended with.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum BoundedRetryError<E> {
    /// The last attempt did not end within its deadline.
    TimedOut {
        /// What was attempted.
        what: &'static str,
        /// The deadline of one attempt.
        after: Duration,
    },
    /// The last attempt failed.
    Failed(E),
}

impl<E: std::fmt::Display> std::fmt::Display for BoundedRetryError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TimedOut { what, after } => {
                write!(f, "{what}: attempt timed out after {} s", after.as_secs())
            }
            Self::Failed(error) => write!(f, "{error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for BoundedRetryError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TimedOut { .. } => None,
            Self::Failed(error) => Some(error),
        }
    }
}

/// Runs `attempt` up to `attempts` times (at least once), each bounded by `per_attempt`, until one
/// succeeds. The closure gets the attempt number (from 1) and must open a fresh circuit each time.
/// Returns how the last attempt ended. The total is bounded by `attempts * per_attempt`; a
/// caller's own deadline (a submission's) still bounds the whole.
pub(crate) async fn with_bounded_retry<T, E, F, Fut>(
    attempts: u32,
    per_attempt: Duration,
    what: &'static str,
    mut attempt: F,
) -> Result<T, BoundedRetryError<E>>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let attempts = attempts.max(1);
    let mut n = 1;
    loop {
        let last = match tokio::time::timeout(per_attempt, attempt(n)).await {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(error)) => BoundedRetryError::Failed(error),
            Err(_) => BoundedRetryError::TimedOut {
                what,
                after: per_attempt,
            },
        };
        if n >= attempts {
            return Err(last);
        }
        tracing::info!(attempt = n, "{what}: retrying on a fresh circuit");
        n += 1;
    }
}

pub struct TorRuntime {
    runtime: PreferredRuntime,
    client: Client,
}

impl TorRuntime {
    #[tracing::instrument]
    pub(crate) fn create(tor_dir: &Path, dangerously_trust_everyone: bool) -> anyhow::Result<Self> {
        // Before the runtime and the client: `Client::create` installs ring as the process-wide
        // provider when none is installed, and Arti's TLS would then stay classical.
        crate::ohttp_engine::install_tls_provider();
        let runtime = PreferredRuntime::create()?;
        let client = runtime.block_on(async {
            Client::create_with_timeouts(
                tor_dir,
                |permissions: &mut fs_mistrust::MistrustBuilder| {
                    if dangerously_trust_everyone {
                        permissions.dangerously_trust_everyone();
                    }
                },
                client_timeouts(),
            )
            .await
        })?;
        Ok(Self { runtime, client })
    }

    /// True when `endpoint` is the gateway of a network `networks` configures, which is never
    /// dialled directly.
    fn is_ohttp_gateway(networks: &OhttpNetworks, endpoint: &Uri) -> bool {
        endpoint
            .host()
            .is_some_and(|h| slipstream_core::ohttp::relay_for(networks, h).is_some())
    }

    /// Refuses `endpoint` when it is the gateway of a network `networks` configures: a gateway
    /// refuses plain gRPC and is reached only through its relay, by the Swift OHTTP transport.
    /// The error names the condition, not the endpoint, whose host is a configured value.
    fn refuse_ohttp_gateway(networks: &OhttpNetworks, endpoint: &Uri) -> anyhow::Result<()> {
        if Self::is_ohttp_gateway(networks, endpoint) {
            return Err(anyhow!(
                "the endpoint is an OHTTP gateway: reached through the OHTTP transport, not dialled over Tor"
            ));
        }
        Ok(())
    }

    pub(crate) fn runtime(&self) -> &PreferredRuntime {
        &self.runtime
    }

    pub(crate) fn client(&self) -> &Client {
        &self.client
    }

    /// Returns a new isolated `TorRuntime ` handle.
    ///
    /// The two `TorRuntime `s will share internal state and configuration, but their
    /// streams will never share circuits with one another.
    ///
    /// Use this method when you want separate parts of your program to each have a
    /// `TorRuntime ` handle, but where you don't want their activities to be linkable to
    /// one another over the Tor network.
    ///
    /// Calling this method is usually preferable to creating a completely separate
    /// `TorRuntime ` instance, since it can share its internals with the existing
    /// `TorRuntime `.
    pub(crate) fn isolated_client(&self) -> Self {
        Self {
            runtime: self.runtime.clone(),
            client: self.client.isolated_client(),
        }
    }

    /// Changes the client's current dormant mode, putting background tasks to sleep or
    /// waking them up as appropriate.
    ///
    /// This can be used to conserve CPU usage if you aren’t planning on using the client
    /// for a while, especially on mobile platforms.
    ///
    /// See the [`ffi::TorDormantMode`] documentation for more details.
    pub(crate) fn set_dormant(&self, mode: ffi::TorDormantMode) {
        self.client.set_dormant(match mode {
            ffi::TorDormantMode::Normal => DormantMode::Normal,
            ffi::TorDormantMode::Soft => DormantMode::Soft,
        });
    }

    /// Connects to the lightwalletd server at the given endpoint.
    ///
    /// Each connection returned by this method is isolated from any other Tor usage.
    pub(crate) fn connect_to_lightwalletd(&self, endpoint: Uri) -> anyhow::Result<LwdConn> {
        self.connect_lightwalletd(endpoint, None)
    }

    pub(crate) fn connect_to_lightwalletd_with_timeout(
        &self,
        endpoint: Uri,
        timeout_ms: u64,
    ) -> anyhow::Result<LwdConn> {
        let submission = SubmissionRuntime::new(timeout_ms)?;
        self.connect_lightwalletd(endpoint, Some(submission))
    }

    fn connect_lightwalletd(
        &self,
        endpoint: Uri,
        submission: Option<SubmissionRuntime>,
    ) -> anyhow::Result<LwdConn> {
        Self::refuse_ohttp_gateway(&installed_networks(), &endpoint)?;

        let runtime = self.runtime.clone();
        let allow_onion_services = false;
        // Each attempt on an isolated client of its own, so a retry escapes a stuck circuit. A
        // submission's deadline still bounds the whole (`run_lwd`).
        let (client, conn) = run_lwd(&runtime, submission.as_ref(), async {
            Ok(with_bounded_retry(
                CONNECT_ATTEMPTS,
                CONNECT_ATTEMPT_TIMEOUT,
                "lightwalletd connect over Tor",
                |_| {
                    let client = self.client.isolated_client();
                    let endpoint = endpoint.clone();
                    async move {
                        let conn = client
                            .connect_to_lightwalletd(endpoint, allow_onion_services)
                            .await?;
                        Ok::<_, zcash_client_backend::tor::Error>((client, conn))
                    }
                },
            )
            .await?)
        })?;

        Ok(LwdConn {
            runtime,
            _client: client,
            conn,
            submission,
        })
    }
}

/// A submission owns the executor polling tonic's connection tasks. Its current-thread
/// executor cannot continue sending between calls, and closing it aborts every connection
/// task before returning. Arti's isolated circuit continues to use its existing runtime.
struct SubmissionRuntime {
    executor: tokio::runtime::Runtime,
    deadline: Instant,
}

impl SubmissionRuntime {
    fn new(timeout_ms: u64) -> anyhow::Result<Self> {
        if timeout_ms == 0 {
            anyhow::bail!("Tor submission timeout must be positive");
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(timeout_ms))
            .ok_or_else(|| anyhow!("Tor submission timeout is too large"))?;
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Self { executor, deadline })
    }

    fn run<T>(&self, operation: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
        if Instant::now() >= self.deadline {
            anyhow::bail!("Tor submission deadline expired");
        }
        self.executor.block_on(async {
            tokio::time::timeout_at(tokio::time::Instant::from_std(self.deadline), operation)
                .await
                .map_err(|_| anyhow!("Tor submission deadline expired"))?
        })
    }
}

fn run_lwd<T>(
    runtime: &PreferredRuntime,
    submission: Option<&SubmissionRuntime>,
    operation: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    if let Some(submission) = submission {
        submission.run(operation)
    } else {
        runtime.clone().block_on(operation)
    }
}

pub struct LwdConn {
    conn: CompactTxStreamerClient<Channel>,
    _client: Client,
    runtime: PreferredRuntime,
    submission: Option<SubmissionRuntime>,
}

impl LwdConn {
    /// Returns information about this lightwalletd instance and the blockchain.
    pub(crate) fn get_lightd_info(&mut self) -> anyhow::Result<service::LightdInfo> {
        Ok(self
            .runtime
            .clone()
            .block_on(self.conn.get_lightd_info(service::Empty {}))?
            .into_inner())
    }

    /// Fetches the height and hash of the block at the tip of the best chain.
    pub(crate) fn get_latest_block(&mut self) -> anyhow::Result<(BlockHeight, BlockHash)> {
        let response = run_lwd(&self.runtime, self.submission.as_ref(), async {
            Ok(self.conn.get_latest_block(service::ChainSpec {}).await?)
        })?
        .into_inner();

        Ok((
            BlockHeight::from_u32(response.height.try_into()?),
            BlockHash::try_from_slice(&response.hash).ok_or_else(|| {
                anyhow!(
                    "Returned block hash has invalid length {}",
                    response.hash.len()
                )
            })?,
        ))
    }

    /// Fetches the transaction with the given ID.
    pub(crate) fn get_transaction(&mut self, txid: TxId) -> anyhow::Result<(Vec<u8>, u64)> {
        let request = service::TxFilter {
            hash: txid.as_ref().to_vec(),
            ..Default::default()
        };

        let response = run_lwd(&self.runtime, self.submission.as_ref(), async {
            Ok(self.conn.get_transaction(request).await?)
        })?
        .into_inner();

        Ok((response.data, response.height))
    }

    /// Submits a transaction to the Zcash network.
    pub(crate) fn send_transaction(&mut self, tx_bytes: Vec<u8>) -> anyhow::Result<()> {
        let request = service::RawTransaction {
            data: tx_bytes,
            ..Default::default()
        };

        let response = run_lwd(&self.runtime, self.submission.as_ref(), async {
            Ok(self.conn.send_transaction(request).await?)
        })?
        .into_inner();

        if response.error_code == 0 {
            Ok(())
        } else {
            Err(anyhow!(
                "Failed to submit transaction ({}): {}",
                response.error_code,
                response.error_message
            ))
        }
    }

    /// Fetches the note commitment tree state corresponding to the given block.
    pub(crate) fn get_tree_state(
        &mut self,
        height: BlockHeight,
    ) -> anyhow::Result<service::TreeState> {
        let request = service::BlockId {
            height: u32::from(height).into(),
            ..Default::default()
        };

        Ok(self
            .runtime
            .clone()
            .block_on(self.conn.get_tree_state(request))?
            .into_inner())
    }

    /// Discovers UTXOs received by the given transparent address in the provided block range, and
    /// invokes the provided callback with the [`WalletTransparentOutput`] corresponding to that
    /// UTXO.
    pub(crate) fn with_taddress_utxos<A>(
        &mut self,
        params: &impl consensus::Parameters,
        address: TransparentAddress,
        start: Option<BlockHeight>,
        limit: Option<u32>,
        mut f: impl FnMut(WalletTransparentOutput<A>) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let request = service::GetAddressUtxosArg {
            addresses: vec![address.encode(params)],
            start_height: start.map_or(0, u64::from),
            max_entries: match limit {
                None => 0,
                Some(0) => return Err(anyhow!("Invalid limit")),
                Some(n) => n,
            },
        };

        self.runtime.clone().block_on(async {
            let mut utxos = self
                .conn
                .get_address_utxos_stream(request)
                .await?
                .into_inner();

            while let Some(result) = utxos.message().await? {
                let recipient_account = None;
                let key_scope = None;
                let funding_account = None;

                f(WalletTransparentOutput::from_parts(
                    OutPoint::new(result.txid[..].try_into()?, result.index.try_into()?),
                    TxOut::new(
                        Zatoshis::from_nonnegative_i64(result.value_zat)?,
                        Script(script::Code(result.script)),
                    ),
                    Some(BlockHeight::from(u32::try_from(result.height)?)),
                    recipient_account,
                    key_scope,
                    funding_account,
                )
                .ok_or(anyhow!(
                    "Received UTXO that doesn't correspond to a valid P2PKH or P2SH address"
                ))?)?;
            }

            Ok(())
        })
    }

    /// Calls the given closure with the transactions corresponding to the given t-address
    /// within the given block range, and the height of the main-chain block they are
    /// mined in (if any).
    pub(crate) fn with_taddress_transactions(
        &mut self,
        params: &impl consensus::Parameters,
        address: TransparentAddress,
        start: BlockHeight,
        end: Option<BlockHeight>,
        mut f: impl FnMut(Vec<u8>, Option<BlockHeight>) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let request = service::TransparentAddressBlockFilter {
            address: address.encode(params),
            range: Some(service::BlockRange {
                start: Some(service::BlockId {
                    height: u32::from(start).into(),
                    ..Default::default()
                }),
                end: end.map(|height| service::BlockId {
                    height: u32::from(height).into(),
                    ..Default::default()
                }),
                pool_types: vec![],
            }),
        };

        self.runtime.clone().block_on(async {
            let mut txs = self.conn.get_taddress_txids(request).await?.into_inner();

            while let Some(tx) = txs.message().await? {
                let mined_height = match tx.height {
                    0 => None,
                    // TODO: Represent "not in main chain".
                    0xffff_ffff_ffff_ffff => None,
                    h => Some(BlockHeight::from_u32(h.try_into()?)),
                };

                f(tx.data, mined_height)?;
            }

            Ok(())
        })
    }
}

impl AddressTransactions for LwdConn {
    type Error = FetchError;

    fn read_address_transactions<P: consensus::Parameters>(
        &mut self,
        network: &P,
        request: &HistoryRequest,
        mut f: impl FnMut(ServerTransaction) -> ControlFlow<()>,
    ) -> Result<(), FetchError> {
        let filter = request.to_filter(network);
        let conn = &mut self.conn;
        let read = async move {
            let mut transactions = conn.get_taddress_transactions(filter).await?.into_inner();
            while let Some(transaction) = transactions.message().await? {
                let transaction = ServerTransaction::from_parts(
                    transaction.data,
                    ReportedHeight::from_server(transaction.height),
                );
                if f(transaction).is_break() {
                    // The stream is dropped on return, which resets it: the rest of the reply is
                    // not read.
                    break;
                }
            }
            Ok::<(), tonic::Status>(())
        };
        // The reading runs where the connection's other calls run, so that a submission
        // connection's executor polls its connection tasks and its deadline bounds the reading.
        // The operation itself never fails, so that the server's failure keeps its code and
        // `run_lwd` fails only for the connection's deadline.
        run_lwd(&self.runtime, self.submission.as_ref(), async move {
            Ok(read.await)
        })
        .map_err(|_| FetchError::DeadlinePassed)?
        .map_err(FetchError::from)
    }
}

#[cfg(test)]
#[path = "tor/submission_tests.rs"]
mod submission_tests;

#[cfg(test)]
#[path = "tor/lightd_info_tests.rs"]
mod lightd_info_tests;

#[cfg(test)]
#[path = "tor/connect_bound_tests.rs"]
mod connect_bound_tests;

#[cfg(test)]
mod gateway_tests {
    use tonic::transport::Uri;
    use zodl_ohttp_client::OhttpNetworks;

    use super::TorRuntime;
    use crate::ohttp_config::example;

    /// Only the gateway of a network OHTTP is configured for is kept from a plain gRPC dial, in
    /// any letter case; with OHTTP off for its network the same host is a plain server.
    #[test]
    fn only_a_configured_gateway_is_refused() {
        let uri = |host: &str| format!("https://{host}:443").parse::<Uri>().expect("a URI");
        let configured = example::networks();
        for host in [
            example::MAINNET.gateway_host.to_owned(),
            example::TESTNET.gateway_host.to_ascii_uppercase(),
        ] {
            assert!(
                TorRuntime::is_ohttp_gateway(&configured, &uri(&host)),
                "{host}"
            );
            assert!(
                !TorRuntime::is_ohttp_gateway(&OhttpNetworks::default(), &uri(&host)),
                "{host}"
            );
        }
        assert!(!TorRuntime::is_ohttp_gateway(
            &configured,
            &uri("zec.rocks")
        ));
    }

    /// The refusal of a configured gateway names the condition, never the endpoint: its host is
    /// a configured value, kept out of every error text whatever its letter case.
    #[test]
    fn gateway_refusal_names_no_host() {
        let uri = |host: &str| format!("https://{host}:443").parse::<Uri>().expect("a URI");
        let configured = example::networks();
        for host in [
            example::MAINNET.gateway_host.to_owned(),
            example::TESTNET.gateway_host.to_ascii_uppercase(),
        ] {
            let message = TorRuntime::refuse_ohttp_gateway(&configured, &uri(&host))
                .expect_err("a configured gateway is refused")
                .to_string()
                .to_ascii_lowercase();
            assert!(message.contains("ohttp gateway"), "{message}");
            for gateway in [example::MAINNET.gateway_host, example::TESTNET.gateway_host] {
                assert!(
                    !message.contains(gateway),
                    "the refusal names a configured gateway host"
                );
            }
        }
        assert!(TorRuntime::refuse_ohttp_gateway(&configured, &uri("zec.rocks")).is_ok());
    }
}
